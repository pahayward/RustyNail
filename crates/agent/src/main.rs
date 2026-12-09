//! rustynail-agent: node daemon and local CLI.

mod console;
mod datapath;
mod netinfo;
mod nft;

use std::{
    collections::BTreeMap,
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use log::{error, info, warn};
use rustynail_common::*;
use rustynail_policy::{Compiled, PacketMeta, Policy, addr16, compile, model::parse_proto, reference_eval};
use serde::{Deserialize, Serialize};

use crate::{
    datapath::{Datapath, Pins},
    netinfo::ZoneMap,
};

#[derive(Parser)]
#[command(name = "rustynail-agent", version, about = "RustyNail firewall node agent")]
struct Cli {
    /// bpffs directory for pinned maps and links. In a container, bind-mount the host's
    /// /sys/fs/bpf at /run/rustynail/bpf: Docker's AppArmor profile blocks writes under /sys/fs.
    #[arg(
        long,
        global = true,
        env = "RUSTYNAIL_PIN_DIR",
        default_value = "/run/rustynail/bpf/rustynail"
    )]
    pin_dir: PathBuf,
    /// Directory for the last applied policy and apply status.
    #[arg(
        long,
        global = true,
        env = "RUSTYNAIL_STATE_DIR",
        default_value = "/var/lib/rustynail"
    )]
    state_dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum EventLog {
    None,
    Drops,
    All,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the node daemon: install the guard, attach eBPF, apply the policy, keep it enforced.
    Run {
        /// Policy file to apply at start (otherwise the last applied policy).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Which data-plane events to log.
        #[arg(long, value_enum, default_value = "drops")]
        events: EventLog,
        /// Console node service (host:port). With --join-token, enrolls on first start.
        #[arg(long, env = "RUSTYNAIL_CONSOLE")]
        console: Option<String>,
        /// One-time join token from the console (used only if not enrolled yet).
        #[arg(long, env = "RUSTYNAIL_JOIN_TOKEN", hide_env_values = true)]
        join_token: Option<String>,
    },
    /// Enroll this node with a console (the daemon then connects by itself).
    Enroll {
        /// Console node service, host:port (default port 8444).
        #[arg(long)]
        console: String,
        #[arg(long, env = "RUSTYNAIL_JOIN_TOKEN", hide_env_values = true)]
        token: String,
    },
    /// Validate a policy and hand it to the running daemon (or apply it directly).
    Apply {
        file: PathBuf,
        #[arg(long, default_value_t = 15)]
        timeout_secs: u64,
    },
    /// Validate a policy and print what it compiles to.
    Check { file: PathBuf },
    /// Counters, interfaces and rule hits.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List tracked flows.
    Flows {
        #[arg(long)]
        json: bool,
    },
    /// Delete every tracked flow (established connections must reconnect).
    Flush,
    /// Evaluate one packet against a policy file (the reference and compiled evaluators).
    Eval {
        file: PathBuf,
        #[arg(long)]
        src: IpAddr,
        #[arg(long)]
        dst: IpAddr,
        #[arg(long, default_value = "tcp")]
        proto: String,
        #[arg(long, default_value_t = 0)]
        sport: u16,
        #[arg(long, default_value_t = 0)]
        dport: u16,
        #[arg(long)]
        in_zone: Option<String>,
        #[arg(long)]
        out_zone: Option<String>,
    },
    /// Detach eBPF from all interfaces. The nftables guard stays and forwards nothing.
    Detach {
        /// Also remove the nftables table and pinned maps (forwarding is then unfiltered).
        #[arg(long)]
        purge: bool,
    },
}

#[derive(Serialize, Deserialize, Default)]
struct ApplyStatus {
    hash: u64,
    ok: bool,
    error: Option<String>,
    generation: u32,
    applied_unix: u64,
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    if let Err(e) = real_main(cli) {
        error!("{e:#}");
        std::process::exit(1);
    }
}

fn real_main(cli: Cli) -> Result<()> {
    let pins = Pins::new(&cli.pin_dir);
    match cli.cmd {
        Cmd::Run {
            policy,
            events,
            console,
            join_token,
        } => run(&pins, &cli.state_dir, policy, events, console, join_token),
        Cmd::Enroll { console, token } => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            fs::create_dir_all(&cli.state_dir)?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let id = rt.block_on(console::enroll(&cli.state_dir, &with_port(&console), &token))?;
            println!("enrolled as node {id}; restart the daemon (or it connects on its next start)");
            Ok(())
        }
        Cmd::Apply { file, timeout_secs } => cmd_apply(&pins, &cli.state_dir, &file, timeout_secs),
        Cmd::Check { file } => cmd_check(&file),
        Cmd::Status { json } => cmd_status(&pins, &cli.state_dir, json),
        Cmd::Flows { json } => cmd_flows(&pins, json),
        Cmd::Flush => {
            let n = datapath::flush_flows(&pins)?;
            println!("deleted {n} flows");
            Ok(())
        }
        Cmd::Eval {
            file,
            src,
            dst,
            proto,
            sport,
            dport,
            in_zone,
            out_zone,
        } => cmd_eval(&file, src, dst, &proto, sport, dport, in_zone, out_zone),
        Cmd::Detach { purge } => cmd_detach(&pins, purge),
    }
}

fn with_port(addr: &str) -> String {
    if addr
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        && !addr.ends_with(']')
    {
        addr.to_string()
    } else {
        format!("{addr}:8444")
    }
}

fn text_hash(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn read_policy(path: &Path) -> Result<(Policy, String)> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let p = Policy::from_toml(&text).with_context(|| format!("in {}", path.display()))?;
    compile(&p)?; // fail early on compile limits too
    Ok((p, text))
}

fn mtime(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// ------------------------------------------------------------------ daemon

struct Applied {
    policy: Option<Policy>,
    zones: ZoneMap,
    nft_fp: Option<String>,
}

fn apply_policy(pins: &Pins, policy: Option<&Policy>) -> Result<(Applied, u32)> {
    let empty = Policy::default();
    let p = policy.unwrap_or(&empty);
    let compiled: Compiled = compile(p)?;
    let ifaces = netinfo::interfaces()?;
    let zones = netinfo::zone_map(p, &compiled, &ifaces);
    let generation = datapath::write_policy(pins, policy, &compiled, &zones)?;
    nft::apply(&nft::render(policy, &zones))?;
    let nft_fp = nft::fingerprint();
    Ok((
        Applied {
            policy: policy.cloned(),
            zones,
            nft_fp,
        },
        generation,
    ))
}

fn preflight(pins: &Pins) -> Result<()> {
    let rel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut it = rel
        .trim()
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|x| x.parse::<u32>().ok());
    let (maj, min) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
    if (maj, min) < (6, 6) {
        bail!("kernel {} is too old: tcx needs 6.6 or later", rel.trim());
    }
    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let base = pins.root.parent().unwrap_or(&pins.root);
    let on_bpffs = mounts.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() > 2 && f[2] == "bpf" && base.starts_with(f[1])
    });
    if !on_bpffs {
        bail!(
            "{} is not on a bpffs mount; mount bpffs (or bind-mount /sys/fs/bpf into the container)",
            base.display()
        );
    }
    if std::process::Command::new("nft")
        .arg("--version")
        .output()
        .is_err()
    {
        bail!("the nft binary (nftables) is required");
    }
    let fwd = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap_or_default();
    if fwd.trim() != "1" {
        warn!("net.ipv4.ip_forward is not 1: the node will not forward");
    }
    Ok(())
}

fn run(
    pins: &Pins,
    state_dir: &Path,
    policy_arg: Option<PathBuf>,
    events: EventLog,
    console_addr: Option<String>,
    join_token: Option<String>,
) -> Result<()> {
    preflight(pins)?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    fs::create_dir_all(state_dir)?;
    let policy_file = state_dir.join("policy.toml");
    let status_file = state_dir.join("applied.json");
    fs::write(state_dir.join("agent.pid"), std::process::id().to_string())?;

    // 1. Guard first: until eBPF approves something, nothing is forwarded.
    if !nft::table_exists() {
        nft::apply(&nft::render(None, &ZoneMap::default()))?;
        info!("installed nftables guard (forward nothing)");
    } else {
        info!("nftables table present; keeping it until the policy is re-applied");
    }

    // 2. Programs. Pinned maps and links are reused, so a restart keeps flows.
    let mut dp = Datapath::load(pins)?;
    let mut known: BTreeMap<String, u32> = BTreeMap::new();
    for i in netinfo::interfaces()? {
        let replaced = dp.attach(&i.name, i.ifindex)?;
        datapath::log_attach(&i.name, replaced);
        datapath::ensure_if_stat(pins, i.ifindex)?;
        known.insert(i.name, i.ifindex);
    }

    // 3. Policy: the one given, else the last applied one, else none (forward nothing).
    //    A console policy that never got confirmed is rolled back first.
    console::recover_pending(state_dir)?;
    if console::enrolled(state_dir) && policy_arg.is_some() && policy_file.exists() {
        info!("enrolled with a console: ignoring --policy, keeping the stored policy");
    } else if let Some(p) = &policy_arg {
        let (_, text) = read_policy(p)?;
        write_atomic(&policy_file, text.as_bytes())?;
    }
    let mut policy_mtime = mtime(&policy_file);
    let initial = if policy_file.exists() {
        match read_policy(&policy_file) {
            Ok((p, text)) => Some((p, text)),
            Err(e) => {
                error!("stored policy is invalid, forwarding nothing: {e:#}");
                None
            }
        }
    } else {
        warn!("no policy yet: forwarding nothing");
        None
    };
    let (mut applied, generation) = apply_policy(pins, initial.as_ref().map(|(p, _)| p))?;
    let hash = initial.as_ref().map(|(_, t)| text_hash(t)).unwrap_or(0);
    write_status(&status_file, hash, Ok(generation))?;
    info!(
        "policy applied (generation {generation}, {} rules)",
        applied.policy.as_ref().map_or(0, |p| p.rules.len())
    );

    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }

    // 4. Console client (if enrolled, or enrolling now with a join token).
    let console = console::start(pins, state_dir, console_addr.map(|a| with_port(&a)), join_token)?;
    if console.is_some() {
        info!("console client started");
    }

    let mut ring = datapath::open_events(pins)?;
    let mut last_slow = Instant::now();
    let mut last_sweep = Instant::now();
    while !STOP.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(250));
        while let Some(item) = ring.next() {
            if item.len() >= std::mem::size_of::<Event>() {
                let ev: Event = unsafe { std::ptr::read_unaligned(item.as_ptr() as *const Event) };
                log_event(&ev, events);
                if let Some(c) = &console
                    && ev.kind != EV_NEW_FLOW
                    && c.events.try_send(ev).is_err()
                {
                    c.events_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        // Policy changes from the console thread.
        if let Some(c) = &console {
            while let Ok(cmd) = c.ctl.try_recv() {
                match cmd {
                    console::Ctl::Apply { policy, reply } => match apply_policy(pins, Some(&policy)) {
                        Ok((a, g)) => {
                            applied = a;
                            let text = policy.to_toml();
                            write_atomic(&policy_file, text.as_bytes())?;
                            policy_mtime = mtime(&policy_file);
                            write_status(&status_file, text_hash(&text), Ok(g))?;
                            info!(
                                "console policy applied (generation {g}, {} rules)",
                                policy.rules.len()
                            );
                            let _ = reply.send(Ok(()));
                        }
                        Err(e) => {
                            error!("applying console policy failed, previous policy stays: {e:#}");
                            let _ = reply.send(Err(format!("{e:#}")));
                        }
                    },
                    console::Ctl::Restore { toml, reply } => {
                        let parsed = match &toml {
                            Some(t) => Policy::from_toml(t).map(Some),
                            None => Ok(None),
                        };
                        let r = parsed.and_then(|p| apply_policy(pins, p.as_ref()));
                        match r {
                            Ok((a, g)) => {
                                applied = a;
                                match &toml {
                                    Some(t) => write_atomic(&policy_file, t.as_bytes())?,
                                    None => {
                                        let _ = fs::remove_file(&policy_file);
                                    }
                                }
                                policy_mtime = mtime(&policy_file);
                                let text = toml.clone().unwrap_or_default();
                                write_status(&status_file, text_hash(&text), Ok(g))?;
                                warn!("rolled back to the previous policy (generation {g})");
                                let _ = reply.send(Ok(()));
                            }
                            Err(e) => {
                                error!("rollback failed: {e:#}");
                                let _ = reply.send(Err(format!("{e:#}")));
                            }
                        }
                    }
                }
            }
        }

        if last_slow.elapsed() < Duration::from_secs(1) {
            continue;
        }
        last_slow = Instant::now();

        // New interfaces get the programs; zone membership may change.
        let mut need_reapply = false;
        let names = netinfo::interface_names();
        let current: Vec<&String> = known.keys().collect();
        if names.iter().collect::<Vec<_>>() != current {
            for i in netinfo::interfaces()? {
                if known.get(&i.name) != Some(&i.ifindex) {
                    match dp.attach(&i.name, i.ifindex) {
                        Ok(r) => datapath::log_attach(&i.name, r),
                        Err(e) => error!("attaching to {}: {e:#}", i.name),
                    }
                    let _ = datapath::ensure_if_stat(pins, i.ifindex);
                }
            }
            known = netinfo::interfaces()?
                .into_iter()
                .map(|i| (i.name, i.ifindex))
                .collect();
            need_reapply = true;
        }

        // A new policy file (from `apply`).
        let m = mtime(&policy_file);
        if m != policy_mtime {
            policy_mtime = m;
            match read_policy(&policy_file) {
                Ok((p, text)) => match apply_policy(pins, Some(&p)) {
                    Ok((a, g)) => {
                        applied = a;
                        need_reapply = false;
                        info!("policy applied (generation {g}, {} rules)", p.rules.len());
                        write_status(&status_file, text_hash(&text), Ok(g))?;
                    }
                    Err(e) => {
                        error!("applying policy failed, previous policy stays: {e:#}");
                        write_status(&status_file, text_hash(&text), Err(format!("{e:#}")))?;
                    }
                },
                Err(e) => {
                    error!("rejected policy file: {e:#}");
                    let text = fs::read_to_string(&policy_file).unwrap_or_default();
                    write_status(&status_file, text_hash(&text), Err(format!("{e:#}")))?;
                }
            }
        }

        if need_reapply {
            let p = applied.policy.clone();
            let compiled = compile(p.as_ref().unwrap_or(&Policy::default()))?;
            let zones = netinfo::zone_map(
                p.as_ref().unwrap_or(&Policy::default()),
                &compiled,
                &netinfo::interfaces()?,
            );
            if zones != applied.zones {
                info!("interface zones changed; re-applying policy");
                match apply_policy(pins, p.as_ref()) {
                    Ok((a, _)) => applied = a,
                    Err(e) => error!("re-applying policy: {e:#}"),
                }
            }
        }

        // Someone changed or flushed our nftables table: restore it.
        let fp = nft::fingerprint();
        if fp != applied.nft_fp {
            warn!("nftables table was changed or removed outside the agent; restoring");
            match nft::apply(&nft::render(applied.policy.as_ref(), &applied.zones)) {
                Ok(()) => applied.nft_fp = nft::fingerprint(),
                Err(e) => error!("restoring nftables: {e:#}"),
            }
        }

        if last_sweep.elapsed() >= Duration::from_secs(30) {
            last_sweep = Instant::now();
            match datapath::sweep(pins) {
                Ok((f, t)) if f + t > 0 => info!("expired {f} flows, {t} orphaned tuples"),
                Ok(_) => {}
                Err(e) => warn!("flow sweep: {e:#}"),
            }
        }
    }
    info!("stopping; programs stay attached and keep filtering");
    Ok(())
}

fn write_status(path: &Path, hash: u64, r: std::result::Result<u32, String>) -> Result<()> {
    let s = ApplyStatus {
        hash,
        ok: r.is_ok(),
        generation: *r.as_ref().unwrap_or(&0),
        error: r.err(),
        applied_unix: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    write_atomic(path, &serde_json::to_vec_pretty(&s)?)
}

fn stat_name(id: u32) -> &'static str {
    STAT_NAMES
        .iter()
        .find(|(i, _)| *i == id)
        .map(|(_, n)| *n)
        .unwrap_or("unknown")
}

fn fmt_addr(a: &[u8; 16]) -> String {
    if is_v4_mapped(a) {
        Ipv4Addr::new(a[12], a[13], a[14], a[15]).to_string()
    } else {
        Ipv6Addr::from(*a).to_string()
    }
}

fn proto_name(p: u8) -> String {
    match p {
        PROTO_TCP => "tcp".into(),
        PROTO_UDP => "udp".into(),
        PROTO_ICMP => "icmp".into(),
        n => n.to_string(),
    }
}

fn log_event(ev: &Event, filter: EventLog) {
    let kind = match ev.kind {
        EV_NEW_FLOW => "new_flow",
        EV_DROP => "drop",
        EV_REJECT => "reject",
        _ => "unknown",
    };
    if filter == EventLog::None || (filter == EventLog::Drops && ev.kind == EV_NEW_FLOW) {
        return;
    }
    let j = serde_json::json!({
        "event": kind,
        "reason": if ev.kind == EV_NEW_FLOW { "allowed" } else { stat_name(ev.reason) },
        "rule": ev.rule_id,
        "ifindex": ev.ifindex,
        "proto": proto_name(ev.key.proto),
        "src": fmt_addr(&ev.key.src),
        "dst": fmt_addr(&ev.key.dst),
        "sport": ev.key.sport,
        "dport": ev.key.dport,
    });
    info!(target: "event", "{j}");
}

// ------------------------------------------------------------------ CLI

fn daemon_alive(state_dir: &Path) -> bool {
    let Ok(pid) = fs::read_to_string(state_dir.join("agent.pid")) else {
        return false;
    };
    let pid = pid.trim();
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|c| {
            String::from_utf8_lossy(&c).contains("rustynail-agent") && pid != std::process::id().to_string()
        })
        .unwrap_or(false)
}

fn cmd_apply(pins: &Pins, state_dir: &Path, file: &Path, timeout_secs: u64) -> Result<()> {
    let (policy, text) = read_policy(file)?;
    let hash = text_hash(&text);
    if console::enrolled(state_dir) {
        warn!("this node is managed by a console: its next deployment replaces this policy");
    }
    if daemon_alive(state_dir) {
        write_atomic(&state_dir.join("policy.toml"), text.as_bytes())?;
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        while Instant::now() < deadline {
            if let Ok(s) = fs::read(state_dir.join("applied.json"))
                && let Ok(st) = serde_json::from_slice::<ApplyStatus>(&s)
                && st.hash == hash
            {
                if st.ok {
                    println!(
                        "applied: generation {}, {} rules",
                        st.generation,
                        policy.rules.len()
                    );
                    return Ok(());
                }
                bail!("daemon rejected the policy: {}", st.error.unwrap_or_default());
            }
            thread::sleep(Duration::from_millis(200));
        }
        bail!("timed out waiting for the daemon to apply the policy");
    }
    if !pins.loaded() {
        bail!("the data plane is not loaded; start `rustynail-agent run` first");
    }
    let (_, g) = apply_policy(pins, Some(&policy))?;
    fs::create_dir_all(state_dir)?;
    write_atomic(&state_dir.join("policy.toml"), text.as_bytes())?;
    println!(
        "applied directly (no daemon): generation {g}, {} rules",
        policy.rules.len()
    );
    Ok(())
}

fn cmd_check(file: &Path) -> Result<()> {
    let (policy, _) = read_policy(file)?;
    let c = compile(&policy)?;
    println!("policy is valid");
    println!(
        "  zones: {}",
        policy
            .zones
            .iter()
            .map(|z| z.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!(
        "  rules: {} ({} implicit from port forwards)",
        c.rules.len(),
        policy.port_forward.len()
    );
    println!(
        "  source prefixes: {}, destination prefixes: {}",
        c.src.len(),
        c.dst.len()
    );
    println!(
        "  port classes: src {}, dst {}",
        c.sport.bitmaps.len(),
        c.dport.bitmaps.len()
    );
    for (i, r) in c.rules.iter().enumerate() {
        println!(
            "  {:>4}  id {:<10} {:<7} {}",
            i,
            r.id,
            action_name(r.action),
            r.name
        );
    }
    Ok(())
}

fn action_name(a: u8) -> &'static str {
    match a {
        ACTION_ALLOW => "allow",
        ACTION_DENY => "deny",
        ACTION_REJECT => "reject",
        _ => "none",
    }
}

fn rule_names(state_dir: &Path) -> BTreeMap<u32, String> {
    read_policy(&state_dir.join("policy.toml"))
        .ok()
        .and_then(|(p, _)| rustynail_policy::flatten(&p).ok())
        .map(|rs| rs.into_iter().map(|r| (r.id, r.name)).collect())
        .unwrap_or_default()
}

fn cmd_status(pins: &Pins, state_dir: &Path, json: bool) -> Result<()> {
    let cfg = datapath::read_config(pins)?;
    let stats = datapath::read_stats(pins)?;
    let ifs = datapath::read_if_stats(pins)?;
    let rules = datapath::read_rule_stats(pins)?;
    let flows = datapath::read_flows(pins)?;
    let names = rule_names(state_dir);
    let ifnames: BTreeMap<u32, String> = netinfo::interfaces()
        .unwrap_or_default()
        .into_iter()
        .map(|i| (i.ifindex, i.name))
        .collect();
    let applied: Option<ApplyStatus> = fs::read(state_dir.join("applied.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let links = fs::read_dir(pins.links()).map(|d| d.count()).unwrap_or(0);
    let est = flows.iter().filter(|f| f.established_tier).count();
    if json {
        let j = serde_json::json!({
            "daemon_running": daemon_alive(state_dir),
            "generation": cfg.active_gen,
            "policy": applied.as_ref().map(|a| serde_json::json!({"ok": a.ok, "error": a.error, "generation": a.generation})),
            "links": links,
            "flows": {"established": est, "half_open": flows.len() - est},
            "counters": STAT_NAMES.iter().map(|(i, n)| (n.to_string(), stats[i])).collect::<BTreeMap<_, _>>(),
            "interfaces": ifs.iter().map(|(k, s)| serde_json::json!({
                "ifindex": k, "name": ifnames.get(k), "rx_packets": s.rx_packets, "rx_bytes": s.rx_bytes,
                "tx_packets": s.tx_packets, "tx_bytes": s.tx_bytes})).collect::<Vec<_>>(),
            "rules": rules.iter().map(|(id, hits)| serde_json::json!({"id": id, "name": names.get(id), "hits": hits})).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&j)?);
        return Ok(());
    }
    println!(
        "daemon: {}",
        if daemon_alive(state_dir) {
            "running"
        } else {
            "not running"
        }
    );
    println!("attached links: {links}   active generation: {}", cfg.active_gen);
    if let Some(a) = &applied {
        println!(
            "policy: {}",
            if a.ok {
                "applied".to_string()
            } else {
                format!("FAILED: {}", a.error.clone().unwrap_or_default())
            }
        );
    }
    println!("flows: {est} established, {} half-open", flows.len() - est);
    println!("\ncounters:");
    for (i, n) in STAT_NAMES.iter() {
        println!("  {:<28} {}", n, stats[i]);
    }
    println!("\ninterfaces:");
    for (k, s) in &ifs {
        println!(
            "  {:<10} rx {} pkts / {} B   tx {} pkts / {} B",
            ifnames.get(k).cloned().unwrap_or_else(|| format!("if{k}")),
            s.rx_packets,
            s.rx_bytes,
            s.tx_packets,
            s.tx_bytes
        );
    }
    println!("\nrule hits:");
    for (id, hits) in &rules {
        println!(
            "  {:<10} {:<8} {}",
            id,
            hits,
            names.get(id).cloned().unwrap_or_default()
        );
    }
    Ok(())
}

fn state_name(s: u8) -> &'static str {
    match s {
        STATE_NEW => "new",
        STATE_EST => "established",
        STATE_FIN => "closing",
        _ => "closed",
    }
}

fn cmd_flows(pins: &Pins, json: bool) -> Result<()> {
    let cfg = datapath::read_config(pins)?;
    let now = datapath::now_ns();
    let flows = datapath::read_flows(pins)?;
    let rows: Vec<serde_json::Value> = flows
        .iter()
        .filter(|f| !datapath::flow_expired(&cfg, &f.rec, now))
        .map(|f| {
            let r = &f.rec;
            serde_json::json!({
                "id": f.id,
                "proto": proto_name(r.orig.proto),
                "src": format!("{}:{}", fmt_addr(&r.orig.src), r.orig.sport),
                "dst": format!("{}:{}", fmt_addr(&r.orig.dst), r.orig.dport),
                "reply": if r.flags & FLOW_REPLY_SET != 0 {
                    Some(format!("{}:{} -> {}:{}", fmt_addr(&r.reply.src), r.reply.sport, fmt_addr(&r.reply.dst), r.reply.dport))
                } else { None },
                "state": state_name(r.state),
                "rule": r.rule_id,
                "to_node": r.flags & FLOW_NODE_LOCAL != 0,
                "packets": [r.packets[0], r.packets[1]],
                "bytes": [r.bytes[0], r.bytes[1]],
                "idle_secs": now.saturating_sub(r.last_seen_ns[0].max(r.last_seen_ns[1])) / 1_000_000_000,
            })
        })
        .collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
    } else {
        println!(
            "{:<10} {:<5} {:<24} {:<24} {:<12} {:>8} {:>8}",
            "id", "proto", "source", "destination", "state", "pkts>", "pkts<"
        );
        for r in &rows {
            println!(
                "{:<10} {:<5} {:<24} {:<24} {:<12} {:>8} {:>8}",
                r["id"],
                r["proto"].as_str().unwrap(),
                r["src"].as_str().unwrap(),
                r["dst"].as_str().unwrap(),
                r["state"].as_str().unwrap(),
                r["packets"][0],
                r["packets"][1]
            );
        }
        println!("{} flows", rows.len());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_eval(
    file: &Path,
    src: IpAddr,
    dst: IpAddr,
    proto: &str,
    sport: u16,
    dport: u16,
    in_zone: Option<String>,
    out_zone: Option<String>,
) -> Result<()> {
    let (policy, _) = read_policy(file)?;
    let c = compile(&policy)?;
    let zone = |z: Option<String>| -> Result<u8> {
        Ok(match z.as_deref() {
            None => ZONE_UNKNOWN,
            Some("node") => ZONE_NODE,
            Some(n) => *c.zone_ids.get(n).with_context(|| format!("unknown zone {n}"))?,
        })
    };
    let proto_n = parse_proto(proto)?.unwrap_or(0);
    let p = PacketMeta {
        src: addr16(src),
        dst: addr16(dst),
        proto: proto_n,
        has_ports: proto_n == PROTO_TCP || proto_n == PROTO_UDP,
        sport,
        dport,
        in_zone: zone(in_zone)?,
        out_zone: zone(out_zone)?,
    };
    let r = reference_eval(&c.rules, &p);
    let k = c.lookup(&p);
    if r != k {
        bail!("internal error: evaluators disagree ({r:?} vs {k:?})");
    }
    match r {
        Some((a, id)) => {
            let name = c
                .rules
                .iter()
                .find(|x| x.id == id)
                .map(|x| x.name.clone())
                .unwrap_or_default();
            println!("{} by rule {id} ({name})", action_name(a));
        }
        None => println!("deny (no rule matched: default deny)"),
    }
    Ok(())
}

fn cmd_detach(pins: &Pins, purge: bool) -> Result<()> {
    let n = datapath::detach_all(pins)?;
    println!("removed {n} pinned links");
    if purge {
        nft::delete_table()?;
        if pins.root.exists() {
            fs::remove_dir_all(&pins.root)?;
        }
        println!("removed nftables table and pinned maps: forwarding is no longer filtered");
    } else {
        nft::apply(&nft::render(None, &ZoneMap::default()))?;
        println!("nftables guard in place: nothing is forwarded");
    }
    Ok(())
}
