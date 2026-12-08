//! Compiles a policy into the classifier tables the eBPF program reads, and
//! provides two evaluators: `reference_eval` matches rules one by one; and
//! `Compiled::lookup` walks the compiled tables exactly as the kernel does.
//! Property tests check that they always agree.

use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
};

use anyhow::{Result, ensure};
use ipnet::IpNet;
use rustynail_common::{
    ACTION_ALLOW, ACTION_DENY, ACTION_REJECT, Bitmap, MAX_PORT_CLASSES, MAX_ZONES, ZONE_FIRST_USER, ZONE_NODE,
};

use crate::model::{Action, IMPLICIT_ID_BASE, NODE_ZONE, Policy, parse_port_range, parse_proto};

/// A 128-bit prefix; IPv4 is stored IPv4-mapped with 96 added to its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    pub addr: [u8; 16],
    pub len: u8,
}

impl Prefix {
    pub fn from_net(n: &IpNet) -> Prefix {
        match n {
            IpNet::V4(v4) => {
                let o = v4.network().octets();
                Prefix {
                    addr: map4(o),
                    len: 96 + v4.prefix_len(),
                }
            }
            IpNet::V6(v6) => Prefix {
                addr: v6.network().octets(),
                len: v6.prefix_len(),
            },
        }
    }
    pub const ANY: Prefix = Prefix {
        addr: [0; 16],
        len: 0,
    };

    pub fn contains(&self, a: &[u8; 16]) -> bool {
        let l = self.len as u32;
        let x = u128::from_be_bytes(self.addr);
        let y = u128::from_be_bytes(*a);
        if l == 0 {
            return true;
        }
        let mask = u128::MAX << (128 - l);
        x & mask == y & mask
    }

    pub fn covers(&self, other: &Prefix) -> bool {
        self.len <= other.len && self.contains(&other.addr)
    }
}

pub fn map4(o: [u8; 4]) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, o[0], o[1], o[2], o[3]]
}

pub fn addr16(a: IpAddr) -> [u8; 16] {
    match a {
        IpAddr::V4(v) => map4(v.octets()),
        IpAddr::V6(v) => v.octets(),
    }
}

/// A packet as the classifier sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub proto: u8,
    pub has_ports: bool,
    pub sport: u16,
    pub dport: u16,
    pub in_zone: u8,
    pub out_zone: u8,
}

/// A rule after zone names are resolved, ready for both evaluators.
#[derive(Debug, Clone)]
pub struct FlatRule {
    pub id: u32,
    pub name: String,
    pub action: u8,
    pub src: Vec<Prefix>,
    pub dst: Vec<Prefix>,
    pub proto: Option<u8>,
    pub sport: Vec<(u16, u16)>,
    pub dport: Vec<(u16, u16)>,
    pub in_zone: Vec<u8>,
    pub out_zone: Vec<u8>,
}

impl FlatRule {
    pub fn matches(&self, p: &PacketMeta) -> bool {
        let addr_ok = |set: &[Prefix], a: &[u8; 16]| set.is_empty() || set.iter().any(|q| q.contains(a));
        let port_ok = |set: &[(u16, u16)], port: u16| {
            set.is_empty() || (p.has_ports && set.iter().any(|&(a, b)| a <= port && port <= b))
        };
        let zone_ok = |set: &[u8], z: u8| set.is_empty() || set.contains(&z);
        addr_ok(&self.src, &p.src)
            && addr_ok(&self.dst, &p.dst)
            && self.proto.is_none_or(|x| x == p.proto)
            && port_ok(&self.sport, p.sport)
            && port_ok(&self.dport, p.dport)
            && zone_ok(&self.in_zone, p.in_zone)
            && zone_ok(&self.out_zone, p.out_zone)
    }
}

/// First matching rule by direct evaluation: returns (action, rule id).
pub fn reference_eval(rules: &[FlatRule], p: &PacketMeta) -> Option<(u8, u32)> {
    rules.iter().find(|r| r.matches(p)).map(|r| (r.action, r.id))
}

#[derive(Debug, Clone)]
pub struct PortTable {
    /// Class id for each port value (class 0 is reserved for packets without ports).
    pub class_of: Vec<u16>,
    /// Bitmap per class.
    pub bitmaps: Vec<Bitmap>,
}

#[derive(Debug, Clone)]
pub struct Compiled {
    /// Zone name -> zone id, for configured zones.
    pub zone_ids: HashMap<String, u8>,
    /// Rules in priority order; bit i in every bitmap refers to rules[i].
    pub rules: Vec<FlatRule>,
    pub src: Vec<(Prefix, Bitmap)>,
    pub dst: Vec<(Prefix, Bitmap)>,
    pub proto: Vec<Bitmap>,
    pub sport: PortTable,
    pub dport: PortTable,
    pub zin: Vec<Bitmap>,
    pub zout: Vec<Bitmap>,
}

fn action_code(a: Action) -> u8 {
    match a {
        Action::Allow => ACTION_ALLOW,
        Action::Deny => ACTION_DENY,
        Action::Reject => ACTION_REJECT,
    }
}

pub fn zone_ids(policy: &Policy) -> HashMap<String, u8> {
    policy
        .zones
        .iter()
        .enumerate()
        .map(|(i, z)| (z.name.clone(), ZONE_FIRST_USER + i as u8))
        .collect()
}

/// Resolves zone names and adds the implicit allow rule for each port forward
/// (placed first: a port forward must not be shadowed by a later deny).
pub fn flatten(policy: &Policy) -> Result<Vec<FlatRule>> {
    let zones = zone_ids(policy);
    let zid = |n: &String| if n == NODE_ZONE { ZONE_NODE } else { zones[n] };
    let mut out = Vec::new();
    for (i, f) in policy.port_forward.iter().enumerate() {
        out.push(FlatRule {
            id: IMPLICIT_ID_BASE + i as u32,
            name: format!("port-forward {}/{} -> {}", f.proto, f.port, f.to),
            action: ACTION_ALLOW,
            src: vec![],
            dst: vec![],
            proto: parse_proto(&f.proto)?,
            sport: vec![],
            dport: vec![(f.port, f.port)],
            in_zone: vec![zid(&f.in_zone)],
            out_zone: vec![ZONE_NODE],
        });
    }
    for r in &policy.rules {
        out.push(FlatRule {
            id: r.effective_id(),
            name: r.name.clone(),
            action: action_code(r.action),
            src: r.src.iter().map(Prefix::from_net).collect(),
            dst: r.dst.iter().map(Prefix::from_net).collect(),
            proto: match &r.proto {
                Some(p) => parse_proto(p)?,
                None => None,
            },
            sport: r
                .sport
                .iter()
                .map(|s| parse_port_range(s))
                .collect::<Result<_>>()?,
            dport: r
                .dport
                .iter()
                .map(|s| parse_port_range(s))
                .collect::<Result<_>>()?,
            in_zone: r.in_zone.iter().map(zid).collect(),
            out_zone: r.out_zone.iter().map(zid).collect(),
        });
    }
    Ok(out)
}

fn addr_table(rules: &[FlatRule], field: impl Fn(&FlatRule) -> &Vec<Prefix>) -> Vec<(Prefix, Bitmap)> {
    let mut prefixes: BTreeSet<Prefix> = BTreeSet::new();
    prefixes.insert(Prefix::ANY);
    for r in rules {
        prefixes.extend(field(r).iter().copied());
    }
    prefixes
        .into_iter()
        .map(|p| {
            // A rule matches every address under p if it has no condition or
            // one of its prefixes covers p (see docs/DESIGN-NOTES.md, Classifier).
            let mut bm = Bitmap::default();
            for (i, r) in rules.iter().enumerate() {
                let set = field(r);
                if set.is_empty() || set.iter().any(|q| q.covers(&p)) {
                    bm.set(i);
                }
            }
            (p, bm)
        })
        .collect()
}

fn port_table(rules: &[FlatRule], field: impl Fn(&FlatRule) -> &Vec<(u16, u16)>) -> Result<PortTable> {
    // Class 0: packets without ports match only rules with no port condition.
    let mut no_port = Bitmap::default();
    for (i, r) in rules.iter().enumerate() {
        if field(r).is_empty() {
            no_port.set(i);
        }
    }
    // Split the port space at every range boundary.
    let mut cuts: BTreeSet<u32> = BTreeSet::new();
    cuts.insert(0);
    for r in rules {
        for &(a, b) in field(r) {
            cuts.insert(a as u32);
            cuts.insert(b as u32 + 1);
        }
    }
    cuts.insert(65536);
    let cuts: Vec<u32> = cuts.into_iter().collect();
    let mut bitmaps = vec![no_port];
    let mut index: HashMap<Vec<u64>, u16> = HashMap::new();
    let mut class_of = vec![0u16; 65536];
    for w in cuts.windows(2) {
        let (lo, hi) = (w[0], w[1]);
        if lo >= 65536 {
            break;
        }
        let mut bm = Bitmap::default();
        for (i, r) in rules.iter().enumerate() {
            let set = field(r);
            if set.is_empty() || set.iter().any(|&(a, b)| a as u32 <= lo && lo <= b as u32) {
                bm.set(i);
            }
        }
        let key = bm.w.to_vec();
        let class = match index.get(&key) {
            Some(c) => *c,
            None => {
                let c = bitmaps.len() as u16;
                ensure!((c as u32) < MAX_PORT_CLASSES, "too many distinct port ranges");
                bitmaps.push(bm);
                index.insert(key, c);
                c
            }
        };
        for port in lo..hi.min(65536) {
            class_of[port as usize] = class;
        }
    }
    Ok(PortTable { class_of, bitmaps })
}

fn zone_table(rules: &[FlatRule], field: impl Fn(&FlatRule) -> &Vec<u8>) -> Vec<Bitmap> {
    (0..MAX_ZONES as u8)
        .map(|z| {
            let mut bm = Bitmap::default();
            for (i, r) in rules.iter().enumerate() {
                let set = field(r);
                if set.is_empty() || set.contains(&z) {
                    bm.set(i);
                }
            }
            bm
        })
        .collect()
}

pub fn compile(policy: &Policy) -> Result<Compiled> {
    policy.validate()?;
    let rules = flatten(policy)?;
    let proto = (0..256u32)
        .map(|p| {
            let mut bm = Bitmap::default();
            for (i, r) in rules.iter().enumerate() {
                if r.proto.is_none_or(|x| x as u32 == p) {
                    bm.set(i);
                }
            }
            bm
        })
        .collect();
    Ok(Compiled {
        zone_ids: zone_ids(policy),
        src: addr_table(&rules, |r| &r.src),
        dst: addr_table(&rules, |r| &r.dst),
        proto,
        sport: port_table(&rules, |r| &r.sport)?,
        dport: port_table(&rules, |r| &r.dport)?,
        zin: zone_table(&rules, |r| &r.in_zone),
        zout: zone_table(&rules, |r| &r.out_zone),
        rules,
    })
}

impl Compiled {
    /// Same algorithm as the eBPF classifier: longest-prefix match per address
    /// field, table lookups for the rest, AND the bitmaps, lowest bit wins.
    pub fn lookup(&self, p: &PacketMeta) -> Option<(u8, u32)> {
        let lpm = |table: &[(Prefix, Bitmap)], a: &[u8; 16]| -> Bitmap {
            table
                .iter()
                .filter(|(q, _)| q.contains(a))
                .max_by_key(|(q, _)| q.len)
                .map(|(_, b)| *b)
                .unwrap_or_default()
        };
        let (sc, dc) = if p.has_ports {
            (
                self.sport.class_of[p.sport as usize],
                self.dport.class_of[p.dport as usize],
            )
        } else {
            (0, 0)
        };
        let parts = [
            lpm(&self.src, &p.src),
            lpm(&self.dst, &p.dst),
            self.proto[p.proto as usize],
            self.sport.bitmaps[sc as usize],
            self.dport.bitmaps[dc as usize],
            self.zin[(p.in_zone as u32 % MAX_ZONES) as usize],
            self.zout[(p.out_zone as u32 % MAX_ZONES) as usize],
        ];
        for i in 0..rustynail_common::BITMAP_WORDS {
            let w = parts.iter().fold(u64::MAX, |acc, b| acc & b.w[i]);
            if w != 0 {
                let bit = i * 64 + w.trailing_zeros() as usize;
                let r = self.rules.get(bit)?;
                return Some((r.action, r.id));
            }
        }
        None
    }
}
