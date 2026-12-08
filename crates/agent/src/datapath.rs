//! eBPF loading, tcx attachment with pinned links, and map access.

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use aya::{
    EbpfLoader,
    maps::{
        Array, HashMap, LpmTrie, Map, MapData, PerCpuArray, PerCpuHashMap, PerCpuValues, RingBuf,
        lpm_trie::Key,
    },
    programs::{
        LinkOrder, SchedClassifier, TcAttach, TcAttachType,
        links::{FdLink, LinkError, PinnedLink},
    },
    sys::SyscallError,
    util::nr_cpus,
};
use log::{info, warn};
use rustynail_common::*;
use rustynail_policy::{Compiled, Policy};

use crate::netinfo::ZoneMap;

static EBPF_OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/rustynail"));

/// Paths under the bpffs pin root for one node instance.
#[derive(Debug, Clone)]
pub struct Pins {
    pub root: PathBuf,
}

impl Pins {
    pub fn new(base: &Path) -> Pins {
        Pins {
            root: base.join(format!("v{MAP_LAYOUT_VERSION}")),
        }
    }
    pub fn maps(&self) -> PathBuf {
        self.root.join("maps")
    }
    pub fn links(&self) -> PathBuf {
        self.root.join("links")
    }
    pub fn link(&self, ifindex: u32, dir: &str) -> PathBuf {
        self.links().join(format!("if{ifindex}-{dir}"))
    }
    pub fn map(&self, name: &str) -> PathBuf {
        self.maps().join(name)
    }
    pub fn loaded(&self) -> bool {
        self.map("CONFIG").exists()
    }
}

/// Loaded programs. Maps are pinned and reused across restarts, so existing
/// flows survive an agent restart or upgrade.
pub struct Datapath {
    ebpf: aya::Ebpf,
    pins: Pins,
}

impl Datapath {
    pub fn load(pins: &Pins) -> Result<Datapath> {
        fs::create_dir_all(pins.maps()).context("creating map pin directory (is bpffs mounted?)")?;
        fs::create_dir_all(pins.links())?;
        let mut ebpf = EbpfLoader::new()
            .default_map_pin_directory(pins.maps())
            .load(EBPF_OBJ)
            .context("loading eBPF object")?;
        for name in ["rn_ingress", "rn_egress"] {
            let prog: &mut SchedClassifier = ebpf
                .program_mut(name)
                .ok_or_else(|| anyhow!("program {name} missing"))?
                .try_into()?;
            prog.load().with_context(|| format!("verifier rejected {name}"))?;
        }
        Ok(Datapath {
            ebpf,
            pins: pins.clone(),
        })
    }

    /// Attaches both programs to an interface, or atomically replaces the
    /// programs behind existing pinned links (no gap in filtering).
    pub fn attach(&mut self, ifname: &str, ifindex: u32) -> Result<bool> {
        let mut replaced = false;
        for (prog_name, dir, at) in [
            ("rn_ingress", "ingress", TcAttachType::Ingress),
            ("rn_egress", "egress", TcAttachType::Egress),
        ] {
            let pin = self.pins.link(ifindex, dir);
            let prog: &mut SchedClassifier = self.ebpf.program_mut(prog_name).unwrap().try_into()?;
            let link_id = match PinnedLink::from_pin(&pin) {
                Ok(old) => {
                    let fd: FdLink = old.into();
                    replaced = true;
                    match prog.attach_to_link(fd.try_into()?) {
                        Ok(id) => id,
                        Err(e) => {
                            // The interface went away and came back: stale pin.
                            warn!("replacing link on {ifname} failed ({e}); re-attaching");
                            let _ = fs::remove_file(&pin);
                            prog.attach(
                                ifindex,
                                TcAttach::Tcx {
                                    attach_type: at,
                                    order: LinkOrder::default(),
                                },
                            )?
                        }
                    }
                }
                Err(LinkError::SyscallError(SyscallError { io_error, .. }))
                    if io_error.kind() == io::ErrorKind::NotFound =>
                {
                    prog.attach(
                        ifindex,
                        TcAttach::Tcx {
                            attach_type: at,
                            order: LinkOrder::default(),
                        },
                    )
                    .with_context(|| format!("attaching {prog_name} to {ifname}"))?
                }
                Err(e) => return Err(e.into()),
            };
            let link = prog.take_link(link_id)?;
            let fd: FdLink = link.try_into()?;
            if !pin.exists() {
                fd.pin(&pin)
                    .with_context(|| format!("pinning link {}", pin.display()))?;
            }
        }
        Ok(replaced)
    }
}

/// Removes pinned links: the programs detach from every interface.
pub fn detach_all(pins: &Pins) -> Result<usize> {
    let mut n = 0;
    if let Ok(d) = fs::read_dir(pins.links()) {
        for e in d.flatten() {
            fs::remove_file(e.path())?;
            n += 1;
        }
    }
    Ok(n)
}

/// Opens a pinned map by name, independently of a loaded `Datapath`.
pub fn open_map(pins: &Pins, name: &str) -> Result<Map> {
    let md = MapData::from_pin(pins.map(name))
        .with_context(|| format!("opening pinned map {name} (is the agent running?)"))?;
    Ok(Map::from_map_data(md)?)
}

pub fn read_config(pins: &Pins) -> Result<Config> {
    let a: Array<MapData, Config> = open_map(pins, "CONFIG")?.try_into()?;
    Ok(a.get(&0, 0)?)
}

fn per_cpu<T: aya::Pod + Copy>(v: T) -> Result<PerCpuValues<T>> {
    Ok(PerCpuValues::try_from(vec![
        v;
        nr_cpus().map_err(|(_, e)| e)?.get()
            as usize
    ])?)
}

fn config_from(policy: Option<&Policy>, gen_: u32) -> Config {
    let s = policy.map(|p| p.settings.clone()).unwrap_or_default();
    let t = &s.timeouts;
    let sec = 1_000_000_000u64;
    let mut timeouts_ns = [0u64; TIMEOUTS];
    timeouts_ns[TO_TCP_SYN] = t.tcp_syn * sec;
    timeouts_ns[TO_TCP_EST] = t.tcp_established * sec;
    timeouts_ns[TO_TCP_FIN] = t.tcp_fin * sec;
    timeouts_ns[TO_TCP_CLOSE] = t.tcp_close * sec;
    timeouts_ns[TO_UDP_NEW] = t.udp_new * sec;
    timeouts_ns[TO_UDP_EST] = t.udp_established * sec;
    timeouts_ns[TO_ICMP] = t.icmp * sec;
    timeouts_ns[TO_OTHER] = t.other * sec;
    let (rate_interval_ns, rate_tolerance_ns) = if s.new_flows_per_second == 0 {
        (0, 0)
    } else {
        let iv = sec / s.new_flows_per_second as u64;
        (iv, iv * s.new_flow_burst.max(1) as u64)
    };
    Config {
        active_gen: gen_,
        flags: 0,
        rate_interval_ns,
        rate_tolerance_ns,
        timeouts_ns,
    }
}

fn addr_key(gen_: u32, addr: &[u8; 16], len: u8) -> Key<AddrKey> {
    let mut k = AddrKey::default();
    k.gen_and_addr[0] = gen_ as u8;
    k.gen_and_addr[1..17].copy_from_slice(addr);
    Key::new(8 + len as u32, k)
}

/// Writes the compiled policy into the inactive generation, then switches the
/// active generation in one map write. Packets see either the old or the new
/// tables, never a mix. Flows are re-checked against the new policy lazily.
pub fn write_policy(pins: &Pins, policy: Option<&Policy>, c: &Compiled, zones: &ZoneMap) -> Result<u32> {
    let mut config: Array<MapData, Config> = open_map(pins, "CONFIG")?.try_into()?;
    let cur = config.get(&0, 0)?;
    let initialised = cur.timeouts_ns[TO_TCP_EST] != 0;
    let g = if initialised { (cur.active_gen + 1) & 1 } else { 1 };

    let mut rules: Array<MapData, RuleInfo> = open_map(pins, "RULES")?.try_into()?;
    for i in 0..MAX_RULES {
        let ri = match c.rules.get(i as usize) {
            Some(r) => RuleInfo {
                rule_id: r.id,
                action: r.action,
                _pad: [0; 3],
            },
            None => RuleInfo::default(),
        };
        rules.set(g * MAX_RULES + i, &ri, 0)?;
    }

    let mut proto: Array<MapData, Bitmap> = open_map(pins, "PROTO_BM")?.try_into()?;
    for (p, bm) in c.proto.iter().enumerate() {
        proto.set(g * 256 + p as u32, bm, 0)?;
    }

    for (cls_name, bm_name, table) in [
        ("SPORT_CLASS", "SPORT_BM", &c.sport),
        ("DPORT_CLASS", "DPORT_BM", &c.dport),
    ] {
        let mut cls: Array<MapData, u16> = open_map(pins, cls_name)?.try_into()?;
        for (port, class) in table.class_of.iter().enumerate() {
            cls.set(g * PORT_SPACE + port as u32, class, 0)?;
        }
        let mut bms: Array<MapData, Bitmap> = open_map(pins, bm_name)?.try_into()?;
        for (i, bm) in table.bitmaps.iter().enumerate() {
            bms.set(g * MAX_PORT_CLASSES + i as u32, bm, 0)?;
        }
    }

    for (name, table) in [("ZIN_BM", &c.zin), ("ZOUT_BM", &c.zout)] {
        let mut a: Array<MapData, Bitmap> = open_map(pins, name)?.try_into()?;
        for (z, bm) in table.iter().enumerate() {
            a.set(g * MAX_ZONES + z as u32, bm, 0)?;
        }
    }

    for (name, entries) in [("SRC_TRIE", &c.src), ("DST_TRIE", &c.dst)] {
        let mut trie: LpmTrie<MapData, AddrKey, Bitmap> = open_map(pins, name)?.try_into()?;
        let stale: Vec<Key<AddrKey>> = trie
            .keys()
            .filter_map(|k| k.ok())
            .filter(|k| k.data().gen_and_addr[0] == g as u8)
            .collect();
        for k in stale {
            trie.remove(&k)?;
        }
        for (p, bm) in entries.iter() {
            trie.insert(&addr_key(g, &p.addr, p.len), bm, 0)?;
        }
    }

    let mut iz: HashMap<MapData, u64, u32> = open_map(pins, "IFACE_ZONE")?.try_into()?;
    let stale: Vec<u64> = iz
        .keys()
        .filter_map(|k| k.ok())
        .filter(|k| (k >> 32) as u32 == g)
        .collect();
    for k in stale {
        iz.remove(&k)?;
    }
    for (ifindex, zone) in &zones.by_ifindex {
        iz.insert(&(((g as u64) << 32) | *ifindex as u64), &(*zone as u32), 0)?;
    }

    // The switch.
    config.set(0, &config_from(policy, g), 0)?;
    // Let packets already using the old generation finish before it can be rewritten.
    thread::sleep(Duration::from_millis(50));
    Ok(g)
}

pub fn read_stats(pins: &Pins) -> Result<BTreeMap<u32, u64>> {
    let a: PerCpuArray<MapData, u64> = open_map(pins, "STATS")?.try_into()?;
    let mut out = BTreeMap::new();
    for i in 0..ST_COUNT {
        out.insert(i, a.get(&i, 0)?.iter().sum());
    }
    Ok(out)
}

pub fn read_if_stats(pins: &Pins) -> Result<BTreeMap<u32, IfStat>> {
    let m: PerCpuHashMap<MapData, u32, IfStat> = open_map(pins, "IF_STATS")?.try_into()?;
    let mut out = BTreeMap::new();
    for item in m.iter() {
        let (k, vals) = item?;
        let mut s = IfStat::default();
        for v in vals.iter() {
            s.rx_packets += v.rx_packets;
            s.rx_bytes += v.rx_bytes;
            s.tx_packets += v.tx_packets;
            s.tx_bytes += v.tx_bytes;
        }
        out.insert(k, s);
    }
    Ok(out)
}

pub fn read_rule_stats(pins: &Pins) -> Result<BTreeMap<u32, u64>> {
    let m: PerCpuHashMap<MapData, u32, RuleStat> = open_map(pins, "RULE_STATS")?.try_into()?;
    let mut out = BTreeMap::new();
    for item in m.iter() {
        let (k, vals) = item?;
        out.insert(k, vals.iter().map(|v| v.hits).sum());
    }
    Ok(out)
}

/// Seeds per-CPU counters for an interface so reads always find it.
pub fn ensure_if_stat(pins: &Pins, ifindex: u32) -> Result<()> {
    let mut m: PerCpuHashMap<MapData, u32, IfStat> = open_map(pins, "IF_STATS")?.try_into()?;
    if m.get(&ifindex, 0).is_err() {
        m.insert(&ifindex, per_cpu(IfStat::default())?, 0)?;
    }
    Ok(())
}

pub fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

pub struct FlowEntry {
    pub id: u32,
    pub established_tier: bool,
    pub rec: FlowRec,
}

pub fn read_flows(pins: &Pins) -> Result<Vec<FlowEntry>> {
    let mut out = Vec::new();
    for (name, est) in [("FLOWS_NEW", false), ("FLOWS", true)] {
        let m: HashMap<MapData, u32, FlowRec> = open_map(pins, name)?.try_into()?;
        for item in m.iter() {
            let (id, rec) = item?;
            out.push(FlowEntry {
                id,
                established_tier: est,
                rec,
            });
        }
    }
    Ok(out)
}

fn timeout_ns(cfg: &Config, rec: &FlowRec) -> u64 {
    let idx = match rec.orig.proto {
        PROTO_TCP => match rec.state {
            STATE_NEW => TO_TCP_SYN,
            STATE_EST => TO_TCP_EST,
            STATE_FIN => TO_TCP_FIN,
            _ => TO_TCP_CLOSE,
        },
        PROTO_UDP => {
            if rec.state == STATE_NEW {
                TO_UDP_NEW
            } else {
                TO_UDP_EST
            }
        }
        PROTO_ICMP => TO_ICMP,
        _ => TO_OTHER,
    };
    cfg.timeouts_ns[idx]
}

pub fn flow_expired(cfg: &Config, rec: &FlowRec, now: u64) -> bool {
    let last = rec.last_seen_ns[0].max(rec.last_seen_ns[1]);
    now.saturating_sub(last) > timeout_ns(cfg, rec)
}

/// Removes expired flows and tuples whose flow is gone. The kernel also
/// expires lazily on lookup, so correctness does not depend on this sweep.
pub fn sweep(pins: &Pins) -> Result<(usize, usize)> {
    let cfg = read_config(pins)?;
    let now = now_ns();
    let (mut flows_removed, mut tuples_removed) = (0, 0);
    for (fname, tname) in [("FLOWS_NEW", "TUPLES_NEW"), ("FLOWS", "TUPLES")] {
        let mut flows: HashMap<MapData, u32, FlowRec> = open_map(pins, fname)?.try_into()?;
        let mut tuples: HashMap<MapData, FlowKey, TupleVal> = open_map(pins, tname)?.try_into()?;
        let expired: Vec<(u32, FlowRec)> = flows
            .iter()
            .filter_map(|i| i.ok())
            .filter(|(_, r)| flow_expired(&cfg, r, now))
            .collect();
        for (id, rec) in expired {
            let _ = tuples.remove(&rec.orig);
            if rec.flags & FLOW_REPLY_SET != 0 {
                let _ = tuples.remove(&rec.reply);
            }
            if flows.remove(&id).is_ok() {
                flows_removed += 1;
            }
        }
        let orphans: Vec<FlowKey> = tuples
            .iter()
            .filter_map(|i| i.ok())
            .filter(|(_, tv)| flows.get(&tv.flow_id, 0).is_err())
            .map(|(k, _)| k)
            .collect();
        for k in orphans {
            if tuples.remove(&k).is_ok() {
                tuples_removed += 1;
            }
        }
    }
    Ok((flows_removed, tuples_removed))
}

/// Deletes all flows (used by `flush`).
pub fn flush_flows(pins: &Pins) -> Result<usize> {
    let mut n = 0;
    for name in ["FLOWS_NEW", "FLOWS"] {
        let mut m: HashMap<MapData, u32, FlowRec> = open_map(pins, name)?.try_into()?;
        let keys: Vec<u32> = m.keys().filter_map(|k| k.ok()).collect();
        for k in keys {
            if m.remove(&k).is_ok() {
                n += 1;
            }
        }
    }
    for name in ["TUPLES_NEW", "TUPLES"] {
        let mut m: HashMap<MapData, FlowKey, TupleVal> = open_map(pins, name)?.try_into()?;
        let keys: Vec<FlowKey> = m.keys().filter_map(|k| k.ok()).collect();
        for k in keys {
            let _ = m.remove(&k);
        }
    }
    Ok(n)
}

pub fn open_events(pins: &Pins) -> Result<RingBuf<MapData>> {
    Ok(open_map(pins, "EVENTS")?.try_into()?)
}

pub fn log_attach(ifname: &str, replaced: bool) {
    if replaced {
        info!("replaced programs on {ifname} (pinned links kept)");
    } else {
        info!("attached to {ifname}");
    }
}
