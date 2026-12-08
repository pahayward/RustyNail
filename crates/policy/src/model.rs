//! Policy file model (TOML) and validation.

use std::{collections::HashSet, net::IpAddr, str::FromStr};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

pub const NODE_ZONE: &str = "node";
/// Rule ids at or above this value are reserved for rules the compiler adds.
pub const IMPLICIT_ID_BASE: u32 = 0x8000_0000;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub settings: Settings,
    #[serde(default, rename = "zone")]
    pub zones: Vec<Zone>,
    #[serde(default)]
    pub masquerade: Vec<Masquerade>,
    #[serde(default)]
    pub port_forward: Vec<PortForward>,
    #[serde(default, rename = "rule")]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// Sources allowed to reach the node's SSH port (22) once a policy is active.
    pub admin_sources: Vec<IpNet>,
    /// Drop forwarding to the cloud metadata address 169.254.169.254.
    pub block_metadata: bool,
    /// New flows per second allowed from one source address; 0 disables the limit.
    pub new_flows_per_second: u32,
    /// Burst of new flows allowed above the rate.
    pub new_flow_burst: u32,
    pub timeouts: Timeouts,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            admin_sources: Vec::new(),
            block_metadata: true,
            new_flows_per_second: 0,
            new_flow_burst: 100,
            timeouts: Timeouts::default(),
        }
    }
}

/// Idle timeouts in seconds. TCP established must stay below the kernel's
/// conntrack timeout (NAT state lives there); the node image sets that higher.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Timeouts {
    pub tcp_syn: u64,
    pub tcp_established: u64,
    pub tcp_fin: u64,
    pub tcp_close: u64,
    pub udp_new: u64,
    pub udp_established: u64,
    pub icmp: u64,
    pub other: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            tcp_syn: 30,
            tcp_established: 86_400,
            tcp_fin: 120,
            tcp_close: 10,
            udp_new: 30,
            udp_established: 180,
            icmp: 30,
            other: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    pub name: String,
    /// Interface names that belong to the zone.
    #[serde(default)]
    pub interfaces: Vec<String>,
    /// Interfaces holding an address inside one of these subnets also belong to the zone.
    #[serde(default)]
    pub subnets: Vec<IpNet>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Masquerade {
    pub out_zone: String,
    /// Only translate these sources; empty means all.
    #[serde(default)]
    pub sources: Vec<IpNet>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PortForward {
    pub in_zone: String,
    pub proto: String,
    pub port: u16,
    pub to: IpAddr,
    pub to_port: Option<u16>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    Reject,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Stable id; counters and flow records refer to it. Defaults to a hash of the name.
    pub id: Option<u32>,
    pub name: String,
    pub action: Action,
    #[serde(default)]
    pub in_zone: Vec<String>,
    #[serde(default)]
    pub out_zone: Vec<String>,
    #[serde(default)]
    pub src: Vec<IpNet>,
    #[serde(default)]
    pub dst: Vec<IpNet>,
    /// "tcp", "udp", "icmp", "any" or a protocol number.
    pub proto: Option<String>,
    /// Ports or ranges such as "80" or "8000-8100". Requires proto tcp or udp.
    #[serde(default)]
    pub sport: Vec<String>,
    #[serde(default)]
    pub dport: Vec<String>,
}

pub fn parse_proto(s: &str) -> Result<Option<u8>> {
    Ok(match s.to_ascii_lowercase().as_str() {
        "any" => None,
        "tcp" => Some(6),
        "udp" => Some(17),
        "icmp" => Some(1),
        other => Some(u8::from_str(other).with_context(|| format!("unknown protocol {other:?}"))?),
    })
}

pub fn parse_port_range(s: &str) -> Result<(u16, u16)> {
    let s = s.trim();
    let (a, b) = match s.split_once('-') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (s, s),
    };
    let a: u16 = a.parse().with_context(|| format!("bad port {s:?}"))?;
    let b: u16 = b.parse().with_context(|| format!("bad port {s:?}"))?;
    ensure!(a <= b, "port range {s:?} is reversed");
    Ok((a, b))
}

/// FNV-1a of the rule name, kept below the implicit id range.
pub fn default_rule_id(name: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in name.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    (h % (IMPLICIT_ID_BASE - 1)) + 1
}

impl Rule {
    pub fn effective_id(&self) -> u32 {
        self.id.unwrap_or_else(|| default_rule_id(&self.name))
    }
}

impl Policy {
    pub fn from_toml(text: &str) -> Result<Policy> {
        let p: Policy = toml::from_str(text).context("parsing policy")?;
        p.validate()?;
        Ok(p)
    }

    /// The form policies travel in between console and node.
    pub fn canonical_json(&self) -> String {
        serde_json::to_string(self).expect("policy serialises")
    }

    /// sha256 (hex) of the canonical JSON: the policy's identity on both sides.
    pub fn hash(&self) -> String {
        sha256_hex(self.canonical_json().as_bytes())
    }

    /// Parses the canonical JSON, validates it and checks it against `hash`.
    pub fn from_canonical(json: &str, hash: &str) -> Result<Policy> {
        ensure!(sha256_hex(json.as_bytes()) == hash, "policy hash mismatch");
        let p: Policy = serde_json::from_str(json).context("parsing policy JSON")?;
        p.validate()?;
        ensure!(
            p.canonical_json() == json,
            "policy JSON is not in canonical form (version skew between console and node?)"
        );
        Ok(p)
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("policy serialises to TOML")
    }

    pub fn validate(&self) -> Result<()> {
        let mut zone_names = HashSet::new();
        for z in &self.zones {
            ensure!(!z.name.is_empty(), "zone with empty name");
            ensure!(
                z.name != NODE_ZONE,
                "zone name {NODE_ZONE:?} is reserved for the node itself"
            );
            ensure!(zone_names.insert(z.name.as_str()), "duplicate zone {:?}", z.name);
        }
        let max_zones = (rustynail_common::MAX_ZONES - rustynail_common::ZONE_FIRST_USER as u32) as usize;
        ensure!(self.zones.len() <= max_zones, "at most {max_zones} zones");
        let zone_ok = |n: &str, allow_node: bool| -> Result<()> {
            if n == NODE_ZONE {
                ensure!(allow_node, "zone {NODE_ZONE:?} can only be an out zone");
                return Ok(());
            }
            ensure!(zone_names.contains(n), "unknown zone {n:?}");
            Ok(())
        };
        for m in &self.masquerade {
            zone_ok(&m.out_zone, false).context("masquerade")?;
        }
        for f in &self.port_forward {
            zone_ok(&f.in_zone, false).context("port_forward")?;
            let p = parse_proto(&f.proto)?;
            ensure!(
                matches!(p, Some(6) | Some(17)),
                "port_forward proto must be tcp or udp"
            );
            ensure!(f.to.is_ipv4(), "port_forward target must be IPv4 in this version");
        }
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        for r in &self.rules {
            let ctx = || format!("rule {:?}", r.name);
            ensure!(!r.name.is_empty(), "rule with empty name");
            ensure!(names.insert(r.name.as_str()), "duplicate rule name {:?}", r.name);
            let id = r.effective_id();
            ensure!(
                id != 0 && id < IMPLICIT_ID_BASE,
                "{}: id must be between 1 and {}",
                ctx(),
                IMPLICIT_ID_BASE - 1
            );
            ensure!(ids.insert(id), "{}: duplicate rule id {id}", ctx());
            for z in &r.in_zone {
                zone_ok(z, false).with_context(ctx)?;
            }
            for z in &r.out_zone {
                zone_ok(z, true).with_context(ctx)?;
            }
            let proto = match &r.proto {
                Some(p) => parse_proto(p).with_context(ctx)?,
                None => None,
            };
            if !r.sport.is_empty() || !r.dport.is_empty() {
                ensure!(
                    matches!(proto, Some(6) | Some(17)),
                    "{}: ports need proto tcp or udp",
                    ctx()
                );
            }
            for p in r.sport.iter().chain(r.dport.iter()) {
                parse_port_range(p).with_context(ctx)?;
            }
        }
        let total = self.rules.len() + self.port_forward.len();
        if total > rustynail_common::MAX_RULES as usize {
            bail!(
                "{total} rules (including port forwards) exceed the limit of {}",
                rustynail_common::MAX_RULES
            );
        }
        Ok(())
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}
