//! Types shared by the eBPF programs and userspace. Every map key and value is
//! `#[repr(C)]` with explicit padding so both sides agree on the layout.
#![no_std]

/// Bump when any map layout below changes. Pinned maps live under a directory
/// named after this version, so an upgrade with a new layout starts clean.
pub const MAP_LAYOUT_VERSION: u32 = 1;

// ---- Packet mark (see docs/DESIGN-NOTES.md, "Packet mark") ----
pub const MARK_APPROVED: u32 = 1 << 31;
pub const MARK_INSPECT: u32 = 1 << 30;
pub const MARK_REJECT: u32 = 1 << 29;
pub const MARK_REPLY: u32 = 1 << 28;
pub const MARK_VERDICT_ALLOWED: u32 = 1 << 27;
pub const MARK_FLOW_MASK: u32 = (1 << 27) - 1;

// ---- Classifier sizes ----
/// Flow table sizes (established tier and half-open tier).
pub const FLOWS_MAX: u32 = 65536;
pub const FLOWS_NEW_MAX: u32 = 16384;

pub const MAX_RULES: u32 = 1024;
pub const BITMAP_WORDS: usize = (MAX_RULES / 64) as usize;
pub const GENERATIONS: u32 = 2;
pub const MAX_ZONES: u32 = 64;
/// Zone of interfaces that belong to no configured zone.
pub const ZONE_UNKNOWN: u8 = 0;
/// Destination is the node itself (a local address, before DNAT).
pub const ZONE_NODE: u8 = 1;
/// First id handed to a configured zone.
pub const ZONE_FIRST_USER: u8 = 2;
/// Port classes per generation and direction. Class 0 means "packet has no ports".
pub const MAX_PORT_CLASSES: u32 = 2048;
pub const PORT_SPACE: u32 = 65536;

// ---- Rule actions ----
pub const ACTION_NONE: u8 = 0;
pub const ACTION_ALLOW: u8 = 1;
pub const ACTION_DENY: u8 = 2;
pub const ACTION_REJECT: u8 = 3;

// ---- Flow states ----
pub const STATE_NEW: u8 = 0;
pub const STATE_EST: u8 = 1;
pub const STATE_FIN: u8 = 2;
pub const STATE_CLOSE: u8 = 3;

// ---- Flow record flags ----
pub const FLOW_REPLY_SET: u8 = 1;
pub const FLOW_EST_TIER: u8 = 2;
pub const FLOW_NODE_LOCAL: u8 = 4;

// ---- Timeouts (index into Config::timeouts_ns) ----
pub const TO_TCP_SYN: usize = 0;
pub const TO_TCP_EST: usize = 1;
pub const TO_TCP_FIN: usize = 2;
pub const TO_TCP_CLOSE: usize = 3;
pub const TO_UDP_NEW: usize = 4;
pub const TO_UDP_EST: usize = 5;
pub const TO_ICMP: usize = 6;
pub const TO_OTHER: usize = 7;
pub const TIMEOUTS: usize = 8;

// ---- IP protocol numbers ----
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

// ---- Global counters (index into the STATS per-CPU array) ----
pub const ST_RX_PKTS: u32 = 0;
pub const ST_RX_BYTES: u32 = 1;
pub const ST_FWD_PKTS: u32 = 2;
pub const ST_FWD_BYTES: u32 = 3;
pub const ST_NEW_FLOWS: u32 = 4;
pub const ST_DROP_DEFAULT: u32 = 5;
pub const ST_DROP_RULE: u32 = 6;
pub const ST_REJECT_RULE: u32 = 7;
pub const ST_DROP_NO_SYN: u32 = 8;
pub const ST_DROP_RATELIMIT: u32 = 9;
pub const ST_DROP_PARSE: u32 = 10;
pub const ST_DROP_FLOW_ALLOC: u32 = 11;
pub const ST_DROP_IPV6: u32 = 12;
pub const ST_DROP_EGRESS_GUARD: u32 = 13;
pub const ST_DROP_ICMP_UNRELATED: u32 = 14;
pub const ST_EVENTS_LOST: u32 = 15;
pub const ST_FLOW_EXPIRED: u32 = 16;
pub const ST_FLOW_REVAL_DROP: u32 = 17;
pub const ST_PASS_NONIP: u32 = 18;
pub const ST_PASS_LOCAL: u32 = 19;
pub const ST_FRAG_NONFIRST: u32 = 20;
pub const ST_PROMOTED: u32 = 21;
pub const ST_TX_PKTS: u32 = 22;
pub const ST_TX_BYTES: u32 = 23;
pub const ST_ICMP_RELATED: u32 = 24;
pub const ST_COUNT: u32 = 32;

pub const STAT_NAMES: [(u32, &str); 25] = [
    (ST_RX_PKTS, "rx_packets"),
    (ST_RX_BYTES, "rx_bytes"),
    (ST_TX_PKTS, "tx_packets"),
    (ST_TX_BYTES, "tx_bytes"),
    (ST_FWD_PKTS, "forwarded_packets"),
    (ST_FWD_BYTES, "forwarded_bytes"),
    (ST_NEW_FLOWS, "new_flows"),
    (ST_PROMOTED, "flows_promoted"),
    (ST_FLOW_EXPIRED, "flows_expired"),
    (ST_FLOW_REVAL_DROP, "flows_revoked_by_policy"),
    (ST_ICMP_RELATED, "icmp_related_allowed"),
    (ST_DROP_DEFAULT, "blocked_default_deny"),
    (ST_DROP_RULE, "blocked_rule_deny"),
    (ST_REJECT_RULE, "blocked_rule_reject"),
    (ST_DROP_NO_SYN, "blocked_tcp_no_flow"),
    (ST_DROP_RATELIMIT, "blocked_rate_limit"),
    (ST_DROP_PARSE, "blocked_malformed"),
    (ST_DROP_FLOW_ALLOC, "blocked_flow_table_full"),
    (ST_DROP_IPV6, "blocked_ipv6"),
    (ST_DROP_EGRESS_GUARD, "blocked_egress_guard"),
    (ST_DROP_ICMP_UNRELATED, "blocked_icmp_unrelated"),
    (ST_EVENTS_LOST, "events_lost"),
    (ST_PASS_NONIP, "passed_non_ip"),
    (ST_PASS_LOCAL, "passed_to_node_unmarked"),
    (ST_FRAG_NONFIRST, "passed_non_first_fragment"),
];

// ---- Event kinds ----
pub const EV_NEW_FLOW: u32 = 1;
pub const EV_DROP: u32 = 2;
pub const EV_REJECT: u32 = 3;

/// A 5-tuple. IPv4 addresses are stored IPv4-mapped (`::ffff:a.b.c.d`).
/// Ports are host byte order; for ICMP echo both ports hold the identifier.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct FlowKey {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    pub _pad: [u8; 3],
}

impl FlowKey {
    #[inline(always)]
    pub fn reversed(&self) -> FlowKey {
        FlowKey {
            src: self.dst,
            dst: self.src,
            sport: self.dport,
            dport: self.sport,
            proto: self.proto,
            _pad: [0; 3],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TupleVal {
    pub flow_id: u32,
    /// 0 = original direction, 1 = reply.
    pub dir: u32,
}

/// One record per flow, keyed by flow id. Direction-specific fields are arrays
/// indexed by direction so the two directions never write the same field.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FlowRec {
    /// Original direction as seen at ingress (before NAT).
    pub orig: FlowKey,
    /// Reply direction as recorded at egress (after NAT). Valid if FLOW_REPLY_SET.
    pub reply: FlowKey,
    pub created_ns: u64,
    pub last_seen_ns: [u64; 2],
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub rule_id: u32,
    pub generation: u32,
    pub in_ifindex: u32,
    pub in_zone: u8,
    pub out_zone: u8,
    pub state: u8,
    pub flags: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Bitmap {
    pub w: [u64; BITMAP_WORDS],
}

impl Default for Bitmap {
    fn default() -> Self {
        Bitmap { w: [0; BITMAP_WORDS] }
    }
}

impl Bitmap {
    pub fn set(&mut self, bit: usize) {
        self.w[bit / 64] |= 1u64 << (bit % 64);
    }
    pub fn get(&self, bit: usize) -> bool {
        self.w[bit / 64] & (1u64 << (bit % 64)) != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RuleInfo {
    /// Stable id from the policy; counters are keyed by it.
    pub rule_id: u32,
    pub action: u8,
    pub _pad: [u8; 3],
}

/// LPM trie key data: generation byte, IPv6 (or IPv4-mapped) address, padding.
/// The trie prefix length counts the generation byte: 8 + address prefix.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AddrKey {
    pub gen_and_addr: [u8; 20],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub active_gen: u32,
    pub flags: u32,
    /// GCRA rate limit for new flows per source: emission interval and burst tolerance.
    /// An interval of 0 disables the limit.
    pub rate_interval_ns: u64,
    pub rate_tolerance_ns: u64,
    pub timeouts_ns: [u64; TIMEOUTS],
}

impl Default for Config {
    fn default() -> Self {
        Config {
            active_gen: 0,
            flags: 0,
            rate_interval_ns: 0,
            rate_tolerance_ns: 0,
            timeouts_ns: [0; TIMEOUTS],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IfStat {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RuleStat {
    /// New flows (or stateless packets) that this rule decided.
    pub hits: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Event {
    pub ts_ns: u64,
    pub kind: u32,
    pub reason: u32,
    pub ifindex: u32,
    pub rule_id: u32,
    pub key: FlowKey,
}

/// Returns true if `a` is an IPv4-mapped IPv6 address.
#[inline(always)]
pub fn is_v4_mapped(a: &[u8; 16]) -> bool {
    a[0] == 0
        && a[1] == 0
        && a[2] == 0
        && a[3] == 0
        && a[4] == 0
        && a[5] == 0
        && a[6] == 0
        && a[7] == 0
        && a[8] == 0
        && a[9] == 0
        && a[10] == 0xff
        && a[11] == 0xff
}

#[cfg(feature = "user")]
mod pod {
    use super::*;
    unsafe impl aya::Pod for FlowKey {}
    unsafe impl aya::Pod for TupleVal {}
    unsafe impl aya::Pod for FlowRec {}
    unsafe impl aya::Pod for Bitmap {}
    unsafe impl aya::Pod for RuleInfo {}
    unsafe impl aya::Pod for AddrKey {}
    unsafe impl aya::Pod for Config {}
    unsafe impl aya::Pod for IfStat {}
    unsafe impl aya::Pod for RuleStat {}
    unsafe impl aya::Pod for Event {}
}
