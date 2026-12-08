//! RustyNail TC programs.
//!
//! Ingress: parse, look up the flow, classify new flows, then drop or mark the
//! packet APPROVED / REJECT for the nftables guard. Egress: record the reply
//! tuple of new flows after NAT, count forwarded traffic, and drop anything
//! forwarded that the guard should have stopped (fail closed if nftables is gone).
//!
//! Only IPv4 is forwarded in this version. IPv6 is limited to neighbour
//! discovery addressed to the node.
#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    bindings::{__sk_buff, BPF_ANY, BPF_FIB_LOOKUP_SKIP_NEIGH, BPF_NOEXIST, TC_ACT_OK, TC_ACT_SHOT},
    helpers::{bpf_fib_lookup, bpf_get_prandom_u32, bpf_ktime_get_ns},
    macros::{classifier, map},
    maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, PerCpuHashMap, RingBuf, lpm_trie::Key},
    programs::TcContext,
};
use rustynail_common::*;

const PASS: i32 = TC_ACT_OK as i32;
const DROP: i32 = TC_ACT_SHOT as i32;

const ETH_HLEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

const FIB_SUCCESS: i64 = 0;
const FIB_NOT_FWDED: i64 = 4;

// ---------------------------------------------------------------- maps
// Pinned maps survive agent restarts and program upgrades.

#[map]
static TUPLES: LruHashMap<FlowKey, TupleVal> = LruHashMap::pinned(131072, 0);
#[map]
static TUPLES_NEW: LruHashMap<FlowKey, TupleVal> = LruHashMap::pinned(32768, 0);
#[map]
static FLOWS: LruHashMap<u32, FlowRec> = LruHashMap::pinned(FLOWS_MAX, 0);
#[map]
static FLOWS_NEW: LruHashMap<u32, FlowRec> = LruHashMap::pinned(FLOWS_NEW_MAX, 0);

#[map]
static SRC_TRIE: LpmTrie<AddrKey, Bitmap> = LpmTrie::pinned(32768, 0);
#[map]
static DST_TRIE: LpmTrie<AddrKey, Bitmap> = LpmTrie::pinned(32768, 0);
#[map]
static PROTO_BM: Array<Bitmap> = Array::pinned(GENERATIONS * 256, 0);
#[map]
static SPORT_CLASS: Array<u16> = Array::pinned(GENERATIONS * PORT_SPACE, 0);
#[map]
static DPORT_CLASS: Array<u16> = Array::pinned(GENERATIONS * PORT_SPACE, 0);
#[map]
static SPORT_BM: Array<Bitmap> = Array::pinned(GENERATIONS * MAX_PORT_CLASSES, 0);
#[map]
static DPORT_BM: Array<Bitmap> = Array::pinned(GENERATIONS * MAX_PORT_CLASSES, 0);
#[map]
static ZIN_BM: Array<Bitmap> = Array::pinned(GENERATIONS * MAX_ZONES, 0);
#[map]
static ZOUT_BM: Array<Bitmap> = Array::pinned(GENERATIONS * MAX_ZONES, 0);
#[map]
static RULES: Array<RuleInfo> = Array::pinned(GENERATIONS * MAX_RULES, 0);
/// (generation << 32 | ifindex) -> zone id
#[map]
static IFACE_ZONE: HashMap<u64, u32> = HashMap::pinned(4096, 0);
#[map]
static CONFIG: Array<Config> = Array::pinned(1, 0);

#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::pinned(ST_COUNT, 0);
#[map]
static IF_STATS: PerCpuHashMap<u32, IfStat> = PerCpuHashMap::pinned(1024, 0);
#[map]
static RULE_STATS: PerCpuHashMap<u32, RuleStat> = PerCpuHashMap::pinned(4096, 0);
#[map]
static RATE: LruHashMap<[u8; 16], u64> = LruHashMap::pinned(65536, 0);
#[map]
static EVENTS: RingBuf = RingBuf::pinned(256 * 1024, 0);

/// Per-CPU scratch space so flow records are not built on the 512-byte stack.
#[map]
static SCRATCH: PerCpuArray<FlowRec> = PerCpuArray::with_max_entries(1, 0);

// ---------------------------------------------------------------- helpers

#[inline(always)]
fn stat(i: u32, v: u64) {
    if let Some(p) = STATS.get_ptr_mut(i) {
        unsafe { *p += v };
    }
}

#[inline(always)]
fn if_stat(ifindex: u32, rx: bool, pkts: u64, bytes: u64) {
    match IF_STATS.get_ptr_mut(&ifindex) {
        Some(p) => unsafe {
            if rx {
                (*p).rx_packets += pkts;
                (*p).rx_bytes += bytes;
            } else {
                (*p).tx_packets += pkts;
                (*p).tx_bytes += bytes;
            }
        },
        None => {
            let mut s = IfStat::default();
            if rx {
                s.rx_packets = pkts;
                s.rx_bytes = bytes;
            } else {
                s.tx_packets = pkts;
                s.tx_bytes = bytes;
            }
            let _ = IF_STATS.insert(&ifindex, &s, BPF_ANY as u64);
        }
    }
}

#[inline(always)]
fn rule_hit(rule_id: u32) {
    match RULE_STATS.get_ptr_mut(&rule_id) {
        Some(p) => unsafe { (*p).hits += 1 },
        None => {
            let _ = RULE_STATS.insert(&rule_id, &RuleStat { hits: 1 }, BPF_ANY as u64);
        }
    }
}

#[inline(always)]
fn event(kind: u32, reason: u32, ifindex: u32, rule_id: u32, key: &FlowKey) {
    match EVENTS.reserve::<Event>(0) {
        Some(mut e) => {
            e.write(Event {
                ts_ns: unsafe { bpf_ktime_get_ns() },
                kind,
                reason,
                ifindex,
                rule_id,
                key: *key,
            });
            e.submit(0);
        }
        None => stat(ST_EVENTS_LOST, 1),
    }
}

#[inline(always)]
fn config() -> Option<&'static Config> {
    CONFIG.get(0)
}

#[inline(always)]
fn v4_mapped(a: [u8; 4]) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a[0], a[1], a[2], a[3]]
}

#[inline(always)]
fn ctz(mut w: u64) -> u32 {
    let mut n = 0;
    if w & 0xffff_ffff == 0 {
        n += 32;
        w >>= 32;
    }
    if w & 0xffff == 0 {
        n += 16;
        w >>= 16;
    }
    if w & 0xff == 0 {
        n += 8;
        w >>= 8;
    }
    if w & 0xf == 0 {
        n += 4;
        w >>= 4;
    }
    if w & 0x3 == 0 {
        n += 2;
        w >>= 2;
    }
    if w & 0x1 == 0 {
        n += 1;
    }
    n
}

// ---------------------------------------------------------------- parsing

struct Pkt {
    key: FlowKey,
    l4off: usize,
    tcp_flags: u8,
    icmp_type: u8,
    has_ports: bool,
    icmp_error: bool,
    frag_nonfirst: bool,
}

/// Parses an IPv4 packet that starts at `l3`. Returns None if malformed.
#[inline(always)]
fn parse_ipv4(ctx: &TcContext, l3: usize) -> Option<Pkt> {
    // One helper call per header rather than one per field.
    let h: [u8; 20] = ctx.load(l3).ok()?;
    if h[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((h[0] & 0x0f) as usize) * 4;
    if ihl < 20 {
        return None;
    }
    let frag = u16::from_be_bytes([h[6], h[7]]);
    let proto = h[9];
    let src = [h[12], h[13], h[14], h[15]];
    let dst = [h[16], h[17], h[18], h[19]];
    let mut p = Pkt {
        key: FlowKey {
            src: v4_mapped(src),
            dst: v4_mapped(dst),
            sport: 0,
            dport: 0,
            proto,
            _pad: [0; 3],
        },
        l4off: l3 + ihl,
        tcp_flags: 0,
        icmp_type: 0,
        has_ports: false,
        icmp_error: false,
        frag_nonfirst: frag & 0x1fff != 0,
    };
    if p.frag_nonfirst {
        return Some(p);
    }
    let l4 = p.l4off;
    match proto {
        PROTO_TCP => {
            let t: [u8; 14] = ctx.load(l4).ok()?;
            p.key.sport = u16::from_be_bytes([t[0], t[1]]);
            p.key.dport = u16::from_be_bytes([t[2], t[3]]);
            p.tcp_flags = t[13];
            p.has_ports = true;
        }
        PROTO_UDP => {
            let u: [u8; 4] = ctx.load(l4).ok()?;
            p.key.sport = u16::from_be_bytes([u[0], u[1]]);
            p.key.dport = u16::from_be_bytes([u[2], u[3]]);
            p.has_ports = true;
        }
        PROTO_ICMP => {
            let i: [u8; 8] = ctx.load(l4).ok()?;
            let t = i[0];
            p.icmp_type = t;
            match t {
                0 | 8 => {
                    let id = u16::from_be_bytes([i[4], i[5]]);
                    p.key.sport = id;
                    p.key.dport = id;
                }
                3 | 11 | 12 => p.icmp_error = true,
                _ => {}
            }
        }
        _ => {}
    }
    Some(p)
}

/// The tuple of the packet quoted inside an ICMPv4 error, reversed so that it
/// matches the direction the error travels in.
#[inline(always)]
fn icmp_inner_reversed(ctx: &TcContext, l4: usize) -> Option<FlowKey> {
    let inner = l4 + 8;
    let vihl: u8 = ctx.load(inner).ok()?;
    if vihl >> 4 != 4 {
        return None;
    }
    let ihl = ((vihl & 0x0f) as usize) * 4;
    if ihl < 20 {
        return None;
    }
    let proto: u8 = ctx.load(inner + 9).ok()?;
    let src: [u8; 4] = ctx.load(inner + 12).ok()?;
    let dst: [u8; 4] = ctx.load(inner + 16).ok()?;
    let il4 = inner + ihl;
    let (sp, dp) = match proto {
        PROTO_TCP | PROTO_UDP => {
            let sp: u16 = ctx.load(il4).ok()?;
            let dp: u16 = ctx.load(il4 + 2).ok()?;
            (u16::from_be(sp), u16::from_be(dp))
        }
        PROTO_ICMP => {
            let t: u8 = ctx.load(il4).ok()?;
            if t != 0 && t != 8 {
                return None;
            }
            let id: u16 = u16::from_be(ctx.load(il4 + 4).ok()?);
            (id, id)
        }
        _ => (0, 0),
    };
    Some(FlowKey {
        src: v4_mapped(dst),
        dst: v4_mapped(src),
        sport: dp,
        dport: sp,
        proto,
        _pad: [0; 3],
    })
}

// ---------------------------------------------------------------- classifier

#[inline(always)]
fn iface_zone(gen_: u32, ifindex: u32) -> u8 {
    let k = ((gen_ as u64) << 32) | ifindex as u64;
    match unsafe { IFACE_ZONE.get(&k) } {
        Some(z) => *z as u8,
        None => ZONE_UNKNOWN,
    }
}

#[repr(C)]
struct FibParams {
    family: u8,
    l4_protocol: u8,
    sport: u16,
    dport: u16,
    tot_len: u16,
    ifindex: u32,
    tos: u32,
    src: [u32; 4],
    dst: [u32; 4],
    h_vlan_proto: u16,
    h_vlan_tci: u16,
    smac: [u8; 6],
    dmac: [u8; 6],
}

/// Out zone of a new flow, from the kernel routing table. Returns (zone, local).
#[inline(always)]
fn fib_zone(ctx: &TcContext, key: &FlowKey, ifindex: u32, gen_: u32) -> (u8, bool) {
    let s = &key.src;
    let d = &key.dst;
    let mut p = FibParams {
        family: 2, // AF_INET
        l4_protocol: key.proto,
        sport: key.sport.to_be(),
        dport: key.dport.to_be(),
        tot_len: 0,
        ifindex,
        tos: 0,
        src: [u32::from_ne_bytes([s[12], s[13], s[14], s[15]]), 0, 0, 0],
        dst: [u32::from_ne_bytes([d[12], d[13], d[14], d[15]]), 0, 0, 0],
        h_vlan_proto: 0,
        h_vlan_tci: 0,
        smac: [0; 6],
        dmac: [0; 6],
    };
    let r = unsafe {
        bpf_fib_lookup(
            ctx.as_ptr(),
            &mut p as *mut FibParams as *mut _,
            core::mem::size_of::<FibParams>() as i32,
            BPF_FIB_LOOKUP_SKIP_NEIGH,
        )
    };
    match r {
        FIB_SUCCESS => (iface_zone(gen_, p.ifindex), false),
        FIB_NOT_FWDED => (ZONE_NODE, true),
        _ => (ZONE_UNKNOWN, false),
    }
}

/// First-match rule lookup. Each field yields a bitmap of the rules it allows;
/// the lowest bit set in all of them is the first matching rule.
/// Returns (action << 32 | rule_id), or 0 if no rule matches.
#[inline(never)]
fn classify(gen_: u32, key: &FlowKey, has_ports: bool, in_zone: u8, out_zone: u8) -> u64 {
    classify_inner(gen_, key, has_ports, in_zone, out_zone).unwrap_or(0)
}

#[inline(always)]
fn classify_inner(gen_: u32, key: &FlowKey, has_ports: bool, in_zone: u8, out_zone: u8) -> Option<u64> {
    let g = gen_ & 1;
    let mut k = Key::new(
        8 + 128,
        AddrKey {
            gen_and_addr: [0; 20],
        },
    );
    k.data.gen_and_addr[0] = g as u8;
    k.data.gen_and_addr[1..17].copy_from_slice(&key.src);
    let src_bm = SRC_TRIE.get(&k)?;
    k.data.gen_and_addr[1..17].copy_from_slice(&key.dst);
    let dst_bm = DST_TRIE.get(&k)?;
    let proto_bm = PROTO_BM.get(g * 256 + key.proto as u32)?;
    let (sc, dc) = if has_ports {
        (
            *SPORT_CLASS.get(g * PORT_SPACE + key.sport as u32)? as u32,
            *DPORT_CLASS.get(g * PORT_SPACE + key.dport as u32)? as u32,
        )
    } else {
        (0, 0)
    };
    let sport_bm = SPORT_BM.get(g * MAX_PORT_CLASSES + (sc & (MAX_PORT_CLASSES - 1)))?;
    let dport_bm = DPORT_BM.get(g * MAX_PORT_CLASSES + (dc & (MAX_PORT_CLASSES - 1)))?;
    let zin_bm = ZIN_BM.get(g * MAX_ZONES + (in_zone as u32 & (MAX_ZONES - 1)))?;
    let zout_bm = ZOUT_BM.get(g * MAX_ZONES + (out_zone as u32 & (MAX_ZONES - 1)))?;
    let mut i = 0;
    while i < BITMAP_WORDS {
        let w = src_bm.w[i]
            & dst_bm.w[i]
            & proto_bm.w[i]
            & sport_bm.w[i]
            & dport_bm.w[i]
            & zin_bm.w[i]
            & zout_bm.w[i];
        if w != 0 {
            let bit = (i as u32) * 64 + ctz(w);
            let r = RULES.get(g * MAX_RULES + (bit & (MAX_RULES - 1)))?;
            return Some(((r.action as u64) << 32) | r.rule_id as u64);
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------- flows

struct Found {
    id: u32,
    dir: u32,
    est: bool,
    rec: *mut FlowRec,
}

/// Looks up a tuple. A tuple is only valid while its flow record exists.
#[inline(always)]
fn find(key: &FlowKey) -> Option<Found> {
    if let Some(tv) = unsafe { TUPLES.get(key) } {
        let id = tv.flow_id;
        let dir = tv.dir & 1;
        match FLOWS.get_ptr_mut(&id) {
            Some(rec) => {
                return Some(Found {
                    id,
                    dir,
                    est: true,
                    rec,
                });
            }
            None => {
                let _ = TUPLES.remove(key);
            }
        }
    }
    if let Some(tv) = unsafe { TUPLES_NEW.get(key) } {
        let id = tv.flow_id;
        let dir = tv.dir & 1;
        match FLOWS_NEW.get_ptr_mut(&id) {
            Some(rec) => {
                return Some(Found {
                    id,
                    dir,
                    est: false,
                    rec,
                });
            }
            None => {
                let _ = TUPLES_NEW.remove(key);
            }
        }
    }
    None
}

#[inline(always)]
fn delete_flow(f: &Found) {
    unsafe {
        let rec = &*f.rec;
        if f.est {
            let _ = TUPLES.remove(&rec.orig);
            if rec.flags & FLOW_REPLY_SET != 0 {
                let _ = TUPLES.remove(&rec.reply);
            }
            let _ = FLOWS.remove(&f.id);
        } else {
            let _ = TUPLES_NEW.remove(&rec.orig);
            if rec.flags & FLOW_REPLY_SET != 0 {
                let _ = TUPLES_NEW.remove(&rec.reply);
            }
            let _ = FLOWS_NEW.remove(&f.id);
        }
    }
}

#[inline(always)]
fn timeout_index(proto: u8, state: u8) -> usize {
    match proto {
        PROTO_TCP => match state {
            STATE_NEW => TO_TCP_SYN,
            STATE_EST => TO_TCP_EST,
            STATE_FIN => TO_TCP_FIN,
            _ => TO_TCP_CLOSE,
        },
        PROTO_UDP => {
            if state == STATE_NEW {
                TO_UDP_NEW
            } else {
                TO_UDP_EST
            }
        }
        PROTO_ICMP => TO_ICMP,
        _ => TO_OTHER,
    }
}

#[inline(always)]
fn expired(rec: &FlowRec, now: u64, cfg: &Config) -> bool {
    let last = if rec.last_seen_ns[0] > rec.last_seen_ns[1] {
        rec.last_seen_ns[0]
    } else {
        rec.last_seen_ns[1]
    };
    let idx = timeout_index(rec.orig.proto, rec.state) & (TIMEOUTS - 1);
    now.saturating_sub(last) > cfg.timeouts_ns[idx]
}

/// Moves a flow from the half-open tables to the established tables once a
/// reply has been seen, so floods of new flows cannot evict live ones.
#[inline(always)]
fn promote(id: u32) {
    let Some(rec) = FLOWS_NEW.get_ptr_mut(&id) else {
        return;
    };
    let Some(s) = SCRATCH.get_ptr_mut(0) else { return };
    unsafe {
        *s = *rec;
        (*s).flags |= FLOW_EST_TIER;
        if FLOWS.insert(&id, &*s, BPF_NOEXIST as u64).is_err() {
            return; // flow id collision with an established flow: stay half-open
        }
        let _ = TUPLES.insert(&(*s).orig, &TupleVal { flow_id: id, dir: 0 }, BPF_ANY as u64);
        if (*s).flags & FLOW_REPLY_SET != 0 {
            let _ = TUPLES.insert(&(*s).reply, &TupleVal { flow_id: id, dir: 1 }, BPF_ANY as u64);
            let _ = TUPLES_NEW.remove(&(*s).reply);
        }
        let _ = TUPLES_NEW.remove(&(*s).orig);
        let _ = FLOWS_NEW.remove(&id);
    }
    stat(ST_PROMOTED, 1);
}

#[inline(always)]
fn create_flow(
    key: &FlowKey,
    now: u64,
    gen_: u32,
    rule_id: u32,
    ifindex: u32,
    in_zone: u8,
    out_zone: u8,
    flags: u8,
    pkts: u64,
    bytes: u64,
) -> Option<u32> {
    let s = SCRATCH.get_ptr_mut(0)?;
    unsafe {
        *s = FlowRec::default();
        (*s).orig = *key;
        (*s).created_ns = now;
        (*s).last_seen_ns[0] = now;
        (*s).packets[0] = pkts;
        (*s).bytes[0] = bytes;
        (*s).rule_id = rule_id;
        (*s).generation = gen_;
        (*s).in_ifindex = ifindex;
        (*s).in_zone = in_zone;
        (*s).out_zone = out_zone;
        (*s).state = STATE_NEW;
        (*s).flags = flags;
    }
    let mut tries = 0;
    while tries < 4 {
        tries += 1;
        let id = unsafe { bpf_get_prandom_u32() } & MARK_FLOW_MASK;
        if id == 0 || FLOWS.get_ptr(&id).is_some() {
            continue;
        }
        if FLOWS_NEW.insert(&id, unsafe { &*s }, BPF_NOEXIST as u64).is_ok() {
            let _ = TUPLES_NEW.insert(key, &TupleVal { flow_id: id, dir: 0 }, BPF_ANY as u64);
            return Some(id);
        }
    }
    None
}

/// GCRA limit on new flows per source address.
#[inline(always)]
fn rate_ok(src: &[u8; 16], now: u64, cfg: &Config) -> bool {
    if cfg.rate_interval_ns == 0 {
        return true;
    }
    match RATE.get_ptr_mut(src) {
        Some(p) => unsafe {
            let tat = if *p > now { *p } else { now };
            if tat - now > cfg.rate_tolerance_ns {
                false
            } else {
                *p = tat + cfg.rate_interval_ns;
                true
            }
        },
        None => {
            let _ = RATE.insert(src, &(now + cfg.rate_interval_ns), BPF_ANY as u64);
            true
        }
    }
}

// ---------------------------------------------------------------- ingress

#[classifier]
pub fn rn_ingress(ctx: TcContext) -> i32 {
    ingress(&ctx)
}

#[inline(always)]
fn ingress(ctx: &TcContext) -> i32 {
    let skb = ctx.as_ptr() as *const __sk_buff;
    let (len, segs, ifindex) = unsafe { ((*skb).len, (*skb).gso_segs, (*skb).ifindex) };
    let pkts = if segs > 1 { segs as u64 } else { 1 };
    let bytes = len as u64;
    stat(ST_RX_PKTS, pkts);
    stat(ST_RX_BYTES, bytes);
    if_stat(ifindex, true, pkts, bytes);

    let eth_proto = match ctx.load::<u16>(12) {
        Ok(v) => u16::from_be(v),
        Err(_) => {
            stat(ST_PASS_NONIP, 1);
            return PASS;
        }
    };
    match eth_proto {
        ETH_P_IP => ingress_ipv4(ctx, ifindex, pkts, bytes),
        ETH_P_IPV6 => ingress_ipv6(ctx),
        _ => {
            stat(ST_PASS_NONIP, 1);
            PASS
        }
    }
}

/// IPv6 forwarding is dropped until IPv6 support lands. Only ICMPv6 to
/// link-local or multicast addresses (neighbour discovery) reaches the node.
#[inline(always)]
fn ingress_ipv6(ctx: &TcContext) -> i32 {
    let nh: u8 = match ctx.load(ETH_HLEN + 6) {
        Ok(v) => v,
        Err(_) => return DROP,
    };
    let d0: u8 = ctx.load(ETH_HLEN + 24).unwrap_or(0);
    let d1: u8 = ctx.load(ETH_HLEN + 25).unwrap_or(0);
    let link_local = d0 == 0xfe && (d1 & 0xc0) == 0x80;
    let multicast = d0 == 0xff;
    if nh == PROTO_ICMPV6 && (link_local || multicast) {
        return PASS;
    }
    stat(ST_DROP_IPV6, 1);
    DROP
}

#[inline(always)]
fn ingress_ipv4(ctx: &TcContext, ifindex: u32, pkts: u64, bytes: u64) -> i32 {
    let Some(p) = parse_ipv4(ctx, ETH_HLEN) else {
        stat(ST_DROP_PARSE, 1);
        return DROP;
    };
    if p.frag_nonfirst {
        // Left unmarked: the kernel reassembles it with the first fragment,
        // which carries the verdict.
        stat(ST_FRAG_NONFIRST, 1);
        return PASS;
    }
    let Some(cfg) = config() else { return DROP };
    let gen_ = cfg.active_gen & 1;
    let now = unsafe { bpf_ktime_get_ns() };

    if p.icmp_error {
        return icmp_error(ctx, &p, ifindex, gen_);
    }

    if let Some(f) = find(&p.key) {
        let rec = unsafe { &mut *f.rec };
        let mut live = true;
        if expired(rec, now, cfg) {
            delete_flow(&f);
            stat(ST_FLOW_EXPIRED, 1);
            live = false;
        } else if rec.generation != gen_ {
            // Policy changed since the flow was approved: re-check it.
            let has_ports = rec.orig.proto == PROTO_TCP || rec.orig.proto == PROTO_UDP;
            let v = classify(gen_, &rec.orig, has_ports, rec.in_zone, rec.out_zone);
            if (v >> 32) as u8 == ACTION_ALLOW {
                rec.rule_id = v as u32;
                rec.generation = gen_;
            } else {
                delete_flow(&f);
                stat(ST_FLOW_REVAL_DROP, 1);
                live = false;
            }
        }
        if live {
            let d = (f.dir & 1) as usize;
            let reply_set = rec.flags & FLOW_REPLY_SET;
            rec.last_seen_ns[d] = now;
            rec.packets[d] += pkts;
            rec.bytes[d] += bytes;
            let mut do_promote = false;
            if p.key.proto == PROTO_TCP {
                let fl = p.tcp_flags;
                if fl & TCP_RST != 0 {
                    rec.state = STATE_CLOSE;
                } else if fl & TCP_FIN != 0 {
                    if rec.state != STATE_CLOSE {
                        rec.state = STATE_FIN;
                    }
                } else if d == 1 && rec.state == STATE_NEW && fl & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK)
                {
                    rec.state = STATE_EST;
                    do_promote = !f.est;
                }
            } else if d == 1 && rec.state == STATE_NEW {
                rec.state = STATE_EST;
                do_promote = !f.est;
            }
            if do_promote {
                promote(f.id);
            }
            // Egress only needs the flow id to record the reply tuple; leaving
            // it out once recorded spares egress two lookups per packet.
            let mut mark = MARK_APPROVED;
            if d == 1 {
                mark |= MARK_REPLY | (f.id & MARK_FLOW_MASK);
            } else if reply_set == 0 {
                mark |= f.id & MARK_FLOW_MASK;
            }
            ctx.set_mark(mark);
            return PASS;
        }
    }
    new_flow(ctx, &p, ifindex, gen_, cfg, now, pkts, bytes)
}

#[inline(always)]
fn new_flow(
    ctx: &TcContext,
    p: &Pkt,
    ifindex: u32,
    gen_: u32,
    cfg: &Config,
    now: u64,
    pkts: u64,
    bytes: u64,
) -> i32 {
    let in_zone = iface_zone(gen_, ifindex);
    let (out_zone, local) = fib_zone(ctx, &p.key, ifindex, gen_);
    let v = classify(gen_, &p.key, p.has_ports, in_zone, out_zone);
    let action = (v >> 32) as u8;
    let rule_id = v as u32;
    if action != ACTION_NONE {
        rule_hit(rule_id);
    }
    let creatable = match p.key.proto {
        PROTO_TCP => p.tcp_flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN) == TCP_SYN,
        PROTO_ICMP => p.icmp_type == 8,
        _ => true,
    };
    let stateless_icmp = p.key.proto == PROTO_ICMP && p.icmp_type != 8;

    if local {
        // Addressed to the node (including port forwards before DNAT).
        // nftables' input chain makes the final decision for unmarked packets.
        match action {
            ACTION_ALLOW => {
                let mut mark = MARK_APPROVED;
                if creatable {
                    if let Some(id) = create_flow(
                        &p.key,
                        now,
                        gen_,
                        rule_id,
                        ifindex,
                        in_zone,
                        out_zone,
                        FLOW_NODE_LOCAL,
                        pkts,
                        bytes,
                    ) {
                        mark |= id;
                        stat(ST_NEW_FLOWS, 1);
                    }
                }
                ctx.set_mark(mark);
            }
            ACTION_REJECT => {
                stat(ST_REJECT_RULE, 1);
                event(EV_REJECT, ST_REJECT_RULE, ifindex, rule_id, &p.key);
                ctx.set_mark(MARK_REJECT);
            }
            _ => stat(ST_PASS_LOCAL, 1),
        }
        return PASS;
    }

    match action {
        ACTION_ALLOW => {
            if stateless_icmp {
                ctx.set_mark(MARK_APPROVED);
                return PASS;
            }
            if !creatable {
                stat(ST_DROP_NO_SYN, 1);
                event(EV_DROP, ST_DROP_NO_SYN, ifindex, rule_id, &p.key);
                return DROP;
            }
            if !rate_ok(&p.key.src, now, cfg) {
                stat(ST_DROP_RATELIMIT, 1);
                event(EV_DROP, ST_DROP_RATELIMIT, ifindex, rule_id, &p.key);
                return DROP;
            }
            match create_flow(
                &p.key, now, gen_, rule_id, ifindex, in_zone, out_zone, 0, pkts, bytes,
            ) {
                Some(id) => {
                    stat(ST_NEW_FLOWS, 1);
                    event(EV_NEW_FLOW, 0, ifindex, rule_id, &p.key);
                    ctx.set_mark(MARK_APPROVED | id);
                    PASS
                }
                None => {
                    stat(ST_DROP_FLOW_ALLOC, 1);
                    DROP
                }
            }
        }
        ACTION_REJECT => {
            stat(ST_REJECT_RULE, 1);
            event(EV_REJECT, ST_REJECT_RULE, ifindex, rule_id, &p.key);
            ctx.set_mark(MARK_REJECT);
            PASS
        }
        ACTION_DENY => {
            stat(ST_DROP_RULE, 1);
            event(EV_DROP, ST_DROP_RULE, ifindex, rule_id, &p.key);
            DROP
        }
        _ => {
            stat(ST_DROP_DEFAULT, 1);
            event(EV_DROP, ST_DROP_DEFAULT, ifindex, 0, &p.key);
            DROP
        }
    }
}

/// ICMP errors pass only if they relate to a tracked flow (path MTU discovery
/// keeps working). They never create or change flow state.
#[inline(always)]
fn icmp_error(ctx: &TcContext, p: &Pkt, ifindex: u32, gen_: u32) -> i32 {
    if let Some(inner) = icmp_inner_reversed(ctx, p.l4off) {
        if let Some(f) = find(&inner) {
            stat(ST_ICMP_RELATED, 1);
            ctx.set_mark(MARK_APPROVED | MARK_REPLY | (f.id & MARK_FLOW_MASK));
            return PASS;
        }
    }
    let (_, local) = fib_zone(ctx, &p.key, ifindex, gen_);
    if local {
        // May relate to a connection the node itself opened; conntrack decides.
        stat(ST_PASS_LOCAL, 1);
        return PASS;
    }
    stat(ST_DROP_ICMP_UNRELATED, 1);
    event(EV_DROP, ST_DROP_ICMP_UNRELATED, ifindex, 0, &p.key);
    DROP
}

// ---------------------------------------------------------------- egress

#[classifier]
pub fn rn_egress(ctx: TcContext) -> i32 {
    egress(&ctx)
}

#[inline(always)]
fn egress(ctx: &TcContext) -> i32 {
    let skb = ctx.as_ptr() as *const __sk_buff;
    let (len, segs, ifindex, mark, in_if) = unsafe {
        (
            (*skb).len,
            (*skb).gso_segs,
            (*skb).ifindex,
            (*skb).mark,
            (*skb).ingress_ifindex,
        )
    };
    let pkts = if segs > 1 { segs as u64 } else { 1 };
    let bytes = len as u64;
    stat(ST_TX_PKTS, pkts);
    stat(ST_TX_BYTES, bytes);
    if_stat(ifindex, false, pkts, bytes);

    // Fail closed if nftables did not act on our marks (e.g. its ruleset was flushed).
    if mark & MARK_REJECT != 0 || (mark & MARK_INSPECT != 0 && mark & MARK_VERDICT_ALLOWED == 0) {
        stat(ST_DROP_EGRESS_GUARD, 1);
        return DROP;
    }
    let forwarded = in_if != 0;
    if !forwarded {
        return PASS;
    }
    if mark & MARK_APPROVED == 0 {
        stat(ST_DROP_EGRESS_GUARD, 1);
        return DROP;
    }
    stat(ST_FWD_PKTS, pkts);
    stat(ST_FWD_BYTES, bytes);

    let id = mark & MARK_FLOW_MASK;
    if mark & MARK_REPLY == 0 && id != 0 {
        record_reply(ctx, id);
    }
    PASS
}

/// Records the reply tuple of a flow from its first original-direction packet
/// as it leaves, after NAT, so replies match whether or not NAT was applied.
#[inline(always)]
fn record_reply(ctx: &TcContext, id: u32) {
    let (rec, est) = match FLOWS_NEW.get_ptr_mut(&id) {
        Some(r) => (r, false),
        None => match FLOWS.get_ptr_mut(&id) {
            Some(r) => (r, true),
            None => return, // flow was torn down: never recreate state
        },
    };
    let rec = unsafe { &mut *rec };
    if rec.flags & FLOW_REPLY_SET != 0 {
        return;
    }
    let Ok(eth_proto) = ctx.load::<u16>(12) else {
        return;
    };
    if u16::from_be(eth_proto) != ETH_P_IP {
        return;
    }
    let Some(p) = parse_ipv4(ctx, ETH_HLEN) else {
        return;
    };
    if p.frag_nonfirst || p.icmp_error || (p.key.proto == PROTO_TCP && p.tcp_flags & TCP_RST != 0) {
        return;
    }
    let rev = p.key.reversed();
    let tv = TupleVal { flow_id: id, dir: 1 };
    let ok = if est {
        TUPLES.insert(&rev, &tv, BPF_ANY as u64).is_ok()
    } else {
        TUPLES_NEW.insert(&rev, &tv, BPF_ANY as u64).is_ok()
    };
    if ok {
        rec.reply = rev;
        rec.flags |= FLOW_REPLY_SET;
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
