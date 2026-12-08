//! nftables: NAT, the fail-closed guard, rejects, and the node's input policy.
//! eBPF makes the decisions; these chains act on its packet marks.

use std::{
    io::Write,
    net::IpAddr,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use rustynail_common::{MARK_APPROVED, MARK_REJECT};
use rustynail_policy::{Policy, model::parse_proto};

use crate::netinfo::ZoneMap;

pub const TABLE: &str = "rustynail";
pub const METADATA_ADDR: &str = "169.254.169.254";

fn set_of<T: ToString>(items: &[T]) -> String {
    let v: Vec<String> = items.iter().map(|i| i.to_string()).collect();
    format!("{{ {} }}", v.join(", "))
}

fn quoted(names: &[String]) -> String {
    let v: Vec<String> = names.iter().map(|n| format!("\"{n}\"")).collect();
    format!("{{ {} }}", v.join(", "))
}

/// Builds the whole table. With `policy == None` (no policy applied yet), the
/// node forwards nothing and leaves SSH to the cloud security group.
pub fn render(policy: Option<&Policy>, zones: &ZoneMap) -> String {
    let mut prerouting = Vec::new();
    let mut postrouting = Vec::new();
    let mut forward = Vec::new();
    let mut input = Vec::new();

    let reject_mark = format!("meta mark & {MARK_REJECT:#010x} != 0");
    let approved = format!("meta mark & {MARK_APPROVED:#010x}");

    // Rejects requested by eBPF.
    for chain in [&mut forward, &mut input] {
        chain.push(format!(
            "{reject_mark} meta l4proto tcp counter reject with tcp reset"
        ));
        chain.push(format!(
            "{reject_mark} counter reject with icmpx admin-prohibited"
        ));
    }

    if let Some(p) = policy {
        for m in &p.masquerade {
            let ifs = zones.ifnames.get(&m.out_zone).cloned().unwrap_or_default();
            if ifs.is_empty() {
                continue;
            }
            let v4: Vec<&IpNet> = m.sources.iter().filter(|s| matches!(s, IpNet::V4(_))).collect();
            let src = if m.sources.is_empty() {
                "meta nfproto ipv4".to_string()
            } else if v4.is_empty() {
                continue;
            } else {
                format!("ip saddr {}", set_of(&v4))
            };
            postrouting.push(format!("oifname {} {src} counter masquerade", quoted(&ifs)));
        }
        for f in &p.port_forward {
            let ifs = zones.ifnames.get(&f.in_zone).cloned().unwrap_or_default();
            if ifs.is_empty() {
                continue;
            }
            let proto = match parse_proto(&f.proto) {
                Ok(Some(17)) => "udp",
                _ => "tcp",
            };
            let IpAddr::V4(to) = f.to else { continue };
            let to_port = f.to_port.unwrap_or(f.port);
            prerouting.push(format!(
                "iifname {} meta nfproto ipv4 {proto} dport {} counter dnat ip to {to}:{to_port}",
                quoted(&ifs),
                f.port
            ));
        }
        if p.settings.block_metadata {
            forward.push(format!("ip daddr {METADATA_ADDR} counter drop"));
        }
    }

    // The guard: nothing is forwarded unless eBPF approved it.
    forward.push(format!("{approved} == 0 counter drop"));
    forward.push("counter accept".into());

    // Traffic to the node itself.
    input.push("iif \"lo\" accept".into());
    input.push("ct state established,related accept".into());
    input.push(format!("{approved} != 0 accept"));
    input.push("udp sport 67 udp dport 68 accept".into()); // DHCP replies
    input.push("udp sport 547 udp dport 546 accept".into()); // DHCPv6 replies
    input.push(
        "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-router-solicit } accept"
            .into(),
    );
    match policy {
        None => input.push("tcp dport 22 accept".into()),
        Some(p) => {
            let v4: Vec<&IpNet> = p
                .settings
                .admin_sources
                .iter()
                .filter(|s| matches!(s, IpNet::V4(_)))
                .collect();
            let v6: Vec<&IpNet> = p
                .settings
                .admin_sources
                .iter()
                .filter(|s| matches!(s, IpNet::V6(_)))
                .collect();
            if !v4.is_empty() {
                input.push(format!("ip saddr {} tcp dport 22 accept", set_of(&v4)));
            }
            if !v6.is_empty() {
                input.push(format!("ip6 saddr {} tcp dport 22 accept", set_of(&v6)));
            }
        }
    }
    input.push("counter drop".into());

    let body = |rules: &[String]| rules.iter().map(|r| format!("    {r}\n")).collect::<String>();
    format!(
        "table inet {TABLE}\n\
         delete table inet {TABLE}\n\
         table inet {TABLE} {{\n\
         \x20 chain prerouting {{\n    type nat hook prerouting priority dstnat; policy accept;\n{}  }}\n\
         \x20 chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n{}  }}\n\
         \x20 chain forward {{\n    type filter hook forward priority filter - 10; policy drop;\n{}  }}\n\
         \x20 chain input {{\n    type filter hook input priority filter - 10; policy drop;\n{}  }}\n\
         }}\n",
        body(&prerouting),
        body(&postrouting),
        body(&forward),
        body(&input),
    )
}

/// Applies a ruleset atomically (one nft transaction).
pub fn apply(ruleset: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running nft")?;
    child.stdin.take().unwrap().write_all(ruleset.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "nft failed: {}\nruleset:\n{ruleset}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

pub fn table_exists() -> bool {
    Command::new("nft")
        .args(["list", "table", "inet", TABLE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The table's rules without counter values, for detecting outside changes.
pub fn fingerprint() -> Option<String> {
    let out = Command::new("nft")
        .args(["list", "table", "inet", TABLE])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let re_counter = |l: &str| -> String {
        match l.find("counter packets") {
            Some(i) => {
                let rest = &l[i..];
                // drop "counter packets N bytes M"
                let tail: Vec<&str> = rest.split_whitespace().skip(5).collect();
                format!("{}counter {}", &l[..i], tail.join(" "))
            }
            None => l.to_string(),
        }
    };
    Some(text.lines().map(re_counter).collect::<Vec<_>>().join("\n"))
}

pub fn delete_table() -> Result<()> {
    if table_exists() {
        apply(&format!("delete table inet {TABLE}\n"))?;
    }
    Ok(())
}
