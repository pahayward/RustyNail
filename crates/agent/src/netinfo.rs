//! Interfaces and addresses of the node, and their mapping to policy zones.

use std::{collections::BTreeMap, fs, net::IpAddr, process::Command};

use anyhow::{Context, Result};
use ipnet::IpNet;
use rustynail_policy::{Compiled, Policy};
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub ifindex: u32,
    pub addrs: Vec<IpAddr>,
}

#[derive(Deserialize)]
struct IpAddrJson {
    ifname: String,
    ifindex: u32,
    #[serde(default)]
    addr_info: Vec<AddrInfo>,
}

#[derive(Deserialize)]
struct AddrInfo {
    local: Option<IpAddr>,
}

/// All interfaces except loopback, with their addresses.
pub fn interfaces() -> Result<Vec<Iface>> {
    let out = Command::new("ip")
        .args(["-j", "addr", "show"])
        .output()
        .context("running ip -j addr")?;
    anyhow::ensure!(
        out.status.success(),
        "ip -j addr failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let list: Vec<IpAddrJson> = serde_json::from_slice(&out.stdout).context("parsing ip -j addr")?;
    Ok(list
        .into_iter()
        .filter(|i| i.ifname != "lo")
        .map(|i| Iface {
            name: i.ifname,
            ifindex: i.ifindex,
            addrs: i.addr_info.into_iter().filter_map(|a| a.local).collect(),
        })
        .collect())
}

/// Interface names currently present (cheap; used to notice new interfaces).
pub fn interface_names() -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir("/sys/class/net")
        .map(|d| {
            d.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.retain(|n| n != "lo");
    v.sort();
    v
}

/// ifindex -> zone id, and zone name -> interface names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneMap {
    pub by_ifindex: BTreeMap<u32, u8>,
    pub ifnames: BTreeMap<String, Vec<String>>,
}

pub fn zone_map(policy: &Policy, compiled: &Compiled, ifaces: &[Iface]) -> ZoneMap {
    let mut zm = ZoneMap::default();
    for z in &policy.zones {
        let id = compiled.zone_ids[&z.name];
        let mut names = Vec::new();
        for i in ifaces {
            let by_name = z.interfaces.iter().any(|n| n == &i.name);
            let by_subnet = z
                .subnets
                .iter()
                .any(|s: &IpNet| i.addrs.iter().any(|a| s.contains(a)));
            if (by_name || by_subnet) && !zm.by_ifindex.contains_key(&i.ifindex) {
                zm.by_ifindex.insert(i.ifindex, id);
                names.push(i.name.clone());
            }
        }
        names.sort();
        zm.ifnames.insert(z.name.clone(), names);
    }
    zm
}
