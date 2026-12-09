//! Console client: enrollment, the policy stream with commit-confirm, stats
//! and events. Runs on its own thread with a Tokio runtime; the daemon's main
//! loop stays synchronous and does every data-plane change itself (`Ctl`).
//!
//! Files in `<state>/console/`: config.json, node.key, node.crt, ca.crt,
//! pending.json + rollback.toml (while a policy waits for confirmation),
//! active.json (console version of the enforced policy), last_result.json.

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc as smpsc,
    },
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use log::{error, info, warn};
use rustynail_common::*;
use rustynail_policy::{Policy, compile, model::sha256_hex};
use rustynail_proto::{
    ApplyResult, ApplyStatus, ConfirmRequest, Counter, EnrollRequest, Event as PEvent, EventBatch, Heartbeat,
    Hello, Interface, NodeMessage, PolicyUpdate, RenewRequest, RuleHits, StatsBatch, console_message,
    enrollment_client::EnrollmentClient, node_client::NodeClient, node_message,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

use crate::{
    datapath::{self, Pins},
    netinfo, write_atomic,
};

/// Requests from the console thread to the daemon loop.
pub enum Ctl {
    /// Apply this policy and make it the stored one.
    Apply {
        policy: Box<Policy>,
        reply: smpsc::Sender<Result<(), String>>,
    },
    /// Go back to this stored policy text (None: no policy, forward nothing).
    Restore {
        toml: Option<String>,
        reply: smpsc::Sender<Result<(), String>>,
    },
}

/// The daemon's ends of the channels.
pub struct DaemonSide {
    pub ctl: smpsc::Receiver<Ctl>,
    pub events: smpsc::SyncSender<Event>,
    pub events_dropped: Arc<AtomicU64>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Config {
    addr: String,
    node_id: String,
    not_after_unix: u64,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct Active {
    version_id: u64,
    hash: String,
}

#[derive(Serialize, Deserialize)]
struct Pending {
    version_id: u64,
    hash: String,
    prev: Active,
    had_prev: bool,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct LastResult {
    version_id: u64,
    hash: String,
    status: i32,
    error: String,
    active_version_id: u64,
    active_hash: String,
}

impl From<&LastResult> for ApplyResult {
    fn from(l: &LastResult) -> Self {
        ApplyResult {
            version_id: l.version_id,
            hash: l.hash.clone(),
            status: l.status,
            error: l.error.clone(),
            active_version_id: l.active_version_id,
            active_hash: l.active_hash.clone(),
        }
    }
}

#[derive(Clone)]
struct Paths {
    state: PathBuf,
    dir: PathBuf,
}

impl Paths {
    fn new(state_dir: &Path) -> Paths {
        Paths {
            state: state_dir.to_path_buf(),
            dir: state_dir.join("console"),
        }
    }
    fn f(&self, n: &str) -> PathBuf {
        self.dir.join(n)
    }
    fn policy(&self) -> PathBuf {
        self.state.join("policy.toml")
    }
}

fn read_json<T: for<'a> Deserialize<'a>>(p: &Path) -> Option<T> {
    fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

fn write_json<T: Serialize>(p: &Path, v: &T) -> Result<()> {
    write_atomic(p, &serde_json::to_vec_pretty(v)?)
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let tmp = path.with_extension("tmp");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn enrolled(state_dir: &Path) -> bool {
    Paths::new(state_dir).f("config.json").exists()
}

/// The enforced policy's identity: (console version or 0, hash or "").
fn active_identity(paths: &Paths) -> (u64, String) {
    let Ok(text) = fs::read_to_string(paths.policy()) else {
        return (0, String::new());
    };
    let Ok(p) = Policy::from_toml(&text) else {
        return (0, String::new());
    };
    let hash = p.hash();
    let v = read_json::<Active>(&paths.f("active.json"))
        .filter(|a| a.hash == hash)
        .map_or(0, |a| a.version_id);
    (v, hash)
}

/// At daemon start: a console policy that was applied but never confirmed
/// (the agent died during the confirm window) is rolled back before anything
/// else is applied.
pub fn recover_pending(state_dir: &Path) -> Result<()> {
    let paths = Paths::new(state_dir);
    let Some(p) = read_json::<Pending>(&paths.f("pending.json")) else {
        return Ok(());
    };
    warn!(
        "policy version {} was not confirmed before the agent stopped; rolling back",
        p.version_id
    );
    if p.had_prev {
        fs::copy(paths.f("rollback.toml"), paths.policy()).context("restoring the previous policy")?;
    } else {
        let _ = fs::remove_file(paths.policy());
    }
    write_json(&paths.f("active.json"), &p.prev)?;
    write_json(
        &paths.f("last_result.json"),
        &LastResult {
            version_id: p.version_id,
            hash: p.hash,
            status: ApplyStatus::RolledBack as i32,
            error: "agent restarted before the policy was confirmed".into(),
            active_version_id: p.prev.version_id,
            active_hash: p.prev.hash,
        },
    )?;
    let _ = fs::remove_file(paths.f("pending.json"));
    let _ = fs::remove_file(paths.f("rollback.toml"));
    Ok(())
}

// ---------------------------------------------------------------- TLS

fn tls(paths: &Paths, with_identity: bool) -> Result<ClientTlsConfig> {
    let ca = fs::read_to_string(paths.f("ca.crt")).context("reading ca.crt")?;
    let mut t = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .domain_name(rustynail_proto::SERVER_NAME);
    if with_identity {
        let cert = fs::read_to_string(paths.f("node.crt"))?;
        let key = fs::read_to_string(paths.f("node.key"))?;
        t = t.identity(Identity::from_pem(cert, key));
    }
    Ok(t)
}

fn endpoint(addr: &str, tls: ClientTlsConfig) -> Result<Endpoint> {
    Ok(Endpoint::from_shared(format!("https://{addr}"))?
        .tls_config(tls)?
        .connect_timeout(Duration::from_secs(5))
        .tcp_keepalive(Some(Duration::from_secs(20)))
        .http2_keep_alive_interval(Duration::from_secs(20))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(true))
}

/// A new TCP + TLS connection every time (never pooled).
async fn connect(paths: &Paths, addr: &str) -> Result<Channel> {
    Ok(endpoint(addr, tls(paths, true)?)?.connect().await?)
}

/// Accepts any server certificate; used only to read the console's chain at
/// enrollment, which is then checked against the fingerprint in the token.
#[derive(Debug)]
struct ReadChain(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for ReadChain {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn pem_cert(der: &[u8]) -> String {
    let b = data_encoding::BASE64.encode(der);
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap());
        s.push('\n');
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

/// Reads the console's certificate chain and returns the CA whose sha256
/// matches the join token.
async fn fetch_ca(addr: &str, fingerprint: &str) -> Result<String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ReadChain(provider)))
        .with_no_client_auth();
    let tcp = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(addr))
        .await
        .context("connecting to the console")??;
    let name = rustls::pki_types::ServerName::try_from(rustynail_proto::SERVER_NAME)?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .context("TLS handshake with the console")?;
    let certs = tls.get_ref().1.peer_certificates().unwrap_or_default();
    for c in certs {
        if sha256_hex(c.as_ref()) == fingerprint {
            return Ok(pem_cert(c.as_ref()));
        }
    }
    bail!(
        "the console's CA does not match the fingerprint in the join token (wrong console, or interception)"
    )
}

fn parse_token(token: &str) -> Result<String> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    ensure!(
        parts.len() == 3 && parts[0] == rustynail_proto::TOKEN_PREFIX && parts[2].len() == 64,
        "malformed join token"
    );
    Ok(parts[2].to_ascii_lowercase())
}

fn new_key_and_csr() -> Result<(String, String)> {
    let key = rcgen::KeyPair::generate()?;
    let csr = rcgen::CertificateParams::new(Vec::<String>::new())?
        .serialize_request(&key)?
        .pem()?;
    Ok((key.serialize_pem(), csr))
}

fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub async fn enroll(state_dir: &Path, addr: &str, token: &str) -> Result<String> {
    let paths = Paths::new(state_dir);
    let fp = parse_token(token)?;
    fs::create_dir_all(&paths.dir)?;
    let ca = fetch_ca(addr, &fp).await?;
    write_atomic(&paths.f("ca.crt"), ca.as_bytes())?;
    let (key, csr) = new_key_and_csr()?;
    let ch = endpoint(addr, tls(&paths, false)?)?.connect().await?;
    let r = EnrollmentClient::new(ch)
        .enroll(EnrollRequest {
            token: token.trim().to_string(),
            csr_pem: csr,
            hostname: hostname(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
        })
        .await
        .map_err(|s| anyhow!("enrollment refused: {}", s.message()))?
        .into_inner();
    write_private(&paths.f("node.key"), key.as_bytes())?;
    write_atomic(&paths.f("node.crt"), r.cert_pem.as_bytes())?;
    write_atomic(&paths.f("ca.crt"), r.ca_pem.as_bytes())?;
    write_json(
        &paths.f("config.json"),
        &Config {
            addr: addr.to_string(),
            node_id: r.node_id.clone(),
            not_after_unix: r.not_after_unix,
        },
    )?;
    info!("enrolled with the console as node {}", r.node_id);
    Ok(r.node_id)
}

// ---------------------------------------------------------------- client thread

/// Last stats sent: counters by name, rule hits by id, and whether there was a previous read.
type StatsPrev = (HashMap<String, u64>, BTreeMap<u32, u64>, bool);

struct Ctx {
    paths: Paths,
    pins: Pins,
    ctl: smpsc::Sender<Ctl>,
    events: Mutex<smpsc::Receiver<Event>>,
    events_dropped: Arc<AtomicU64>,
    /// Sender for the current session, if connected.
    outbox: Mutex<Option<mpsc::Sender<NodeMessage>>>,
    updates: mpsc::Sender<PolicyUpdate>,
    stats_prev: Mutex<StatsPrev>,
}

/// Starts the console client if the node is enrolled or can enroll now.
pub fn start(
    pins: &Pins,
    state_dir: &Path,
    addr: Option<String>,
    token: Option<String>,
) -> Result<Option<DaemonSide>> {
    let paths = Paths::new(state_dir);
    if !enrolled(state_dir) && (addr.is_none() || token.is_none()) {
        return Ok(None);
    }
    let (ctl_tx, ctl_rx) = smpsc::channel();
    let (ev_tx, ev_rx) = smpsc::sync_channel(4096);
    let dropped = Arc::new(AtomicU64::new(0));
    let (up_tx, up_rx) = mpsc::channel(8);
    let ctx = Arc::new(Ctx {
        paths,
        pins: pins.clone(),
        ctl: ctl_tx,
        events: Mutex::new(ev_rx),
        events_dropped: dropped.clone(),
        outbox: Mutex::new(None),
        updates: up_tx,
        stats_prev: Mutex::new((HashMap::new(), BTreeMap::new(), false)),
    });
    let sd = state_dir.to_path_buf();
    std::thread::Builder::new()
        .name("console".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(async move {
                if !enrolled(&sd) {
                    let (a, t) = (addr.unwrap(), token.unwrap());
                    let mut wait = 2;
                    while let Err(e) = enroll(&sd, &a, &t).await {
                        error!("enrolling with the console at {a}: {e:#}");
                        tokio::time::sleep(Duration::from_secs(wait)).await;
                        wait = (wait * 2).min(60);
                    }
                }
                tokio::spawn(policy_worker(ctx.clone(), up_rx));
                session_loop(ctx).await;
            });
        })?;
    Ok(Some(DaemonSide {
        ctl: ctl_rx,
        events: ev_tx,
        events_dropped: dropped,
    }))
}

fn config(paths: &Paths) -> Result<Config> {
    read_json(&paths.f("config.json")).context("reading console/config.json")
}

async fn session_loop(ctx: Arc<Ctx>) {
    let mut wait = 1;
    loop {
        if let Err(e) = maybe_renew(&ctx).await {
            warn!("certificate renewal: {e:#}");
        }
        let started = Instant::now();
        match run_session(&ctx).await {
            Ok(()) => info!("console stream closed"),
            Err(e) => warn!("console connection: {e:#}"),
        }
        *ctx.outbox.lock().unwrap() = None;
        if started.elapsed() > Duration::from_secs(60) {
            wait = 1;
        }
        tokio::time::sleep(Duration::from_secs(wait)).await;
        wait = (wait * 2).min(30);
    }
}

/// Renews the client certificate (new key) when a third of its life is left.
async fn maybe_renew(ctx: &Ctx) -> Result<()> {
    let mut cfg = config(&ctx.paths)?;
    let left = cfg.not_after_unix.saturating_sub(unix_now());
    if left > 30 * 86400 {
        return Ok(());
    }
    let (key, csr) = new_key_and_csr()?;
    let ch = connect(&ctx.paths, &cfg.addr).await?;
    let r = NodeClient::new(ch)
        .renew(RenewRequest { csr_pem: csr })
        .await
        .map_err(|s| anyhow!("renew refused: {}", s.message()))?
        .into_inner();
    write_private(&ctx.paths.f("node.key"), key.as_bytes())?;
    write_atomic(&ctx.paths.f("node.crt"), r.cert_pem.as_bytes())?;
    cfg.not_after_unix = r.not_after_unix;
    write_json(&ctx.paths.f("config.json"), &cfg)?;
    info!("renewed the node certificate");
    Ok(())
}

fn interfaces(paths: &Paths) -> Vec<Interface> {
    let ifaces = netinfo::interfaces().unwrap_or_default();
    let policy = fs::read_to_string(paths.policy())
        .ok()
        .and_then(|t| Policy::from_toml(&t).ok())
        .unwrap_or_default();
    let zones: HashMap<u32, String> = compile(&policy)
        .map(|c| {
            let zm = netinfo::zone_map(&policy, &c, &ifaces);
            let names: HashMap<u8, String> = c.zone_ids.iter().map(|(n, i)| (*i, n.clone())).collect();
            zm.by_ifindex
                .iter()
                .filter_map(|(ifx, z)| names.get(z).map(|n| (*ifx, n.clone())))
                .collect()
        })
        .unwrap_or_default();
    ifaces
        .into_iter()
        .map(|i| Interface {
            zone: zones.get(&i.ifindex).cloned().unwrap_or_default(),
            name: i.name,
            addrs: i.addrs.iter().map(|a| a.to_string()).collect(),
        })
        .collect()
}

fn hello(paths: &Paths) -> NodeMessage {
    let (v, h) = active_identity(paths);
    NodeMessage {
        msg: Some(node_message::Msg::Hello(Hello {
            hostname: hostname(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            active_version_id: v,
            active_hash: h,
            interfaces: interfaces(paths),
            last_result: read_json::<LastResult>(&paths.f("last_result.json")).map(|l| (&l).into()),
        })),
    }
}

async fn run_session(ctx: &Arc<Ctx>) -> Result<()> {
    let cfg = config(&ctx.paths)?;
    let ch = connect(&ctx.paths, &cfg.addr).await?;
    let (tx, rx) = mpsc::channel::<NodeMessage>(256);
    tx.send(hello(&ctx.paths)).await?;
    let mut inbound = NodeClient::new(ch)
        .session(ReceiverStream::new(rx))
        .await
        .map_err(|s| anyhow!("{}: {}", s.code(), s.message()))?
        .into_inner();
    info!("connected to the console at {}", cfg.addr);
    *ctx.outbox.lock().unwrap() = Some(tx.clone());
    let mut stats = tokio::time::interval(Duration::from_secs(10));
    let mut events = tokio::time::interval(Duration::from_secs(2));
    let mut refresh = tokio::time::interval(Duration::from_secs(60));
    refresh.tick().await; // the first tick is immediate; Hello was just sent
    loop {
        tokio::select! {
            m = inbound.message() => {
                let Some(m) = m.map_err(|s| anyhow!("{}: {}", s.code(), s.message()))? else { return Ok(()) };
                if let Some(console_message::Msg::Policy(u)) = m.msg {
                    info!("console sent policy version {}", u.version_id);
                    ctx.updates.send(u).await?;
                }
            }
            _ = stats.tick() => {
                let c = ctx.clone();
                if let Ok(Ok(Some(b))) = tokio::task::spawn_blocking(move || stats_batch(&c)).await {
                    tx.send(NodeMessage { msg: Some(node_message::Msg::Stats(b)) }).await?;
                    tx.send(NodeMessage { msg: Some(node_message::Msg::Heartbeat(Heartbeat { unix_time: unix_now() })) }).await?;
                }
            }
            _ = refresh.tick() => {
                // Interfaces and zones may change; also a liveness report.
                tx.send(hello(&ctx.paths)).await?;
            }
            _ = events.tick() => {
                if let Some(b) = event_batch(ctx) {
                    tx.send(NodeMessage { msg: Some(node_message::Msg::Events(b)) }).await?;
                }
            }
        }
    }
}

/// Counter increments since the last batch (the first batch only sets the baseline).
fn stats_batch(ctx: &Ctx) -> Result<Option<StatsBatch>> {
    let stats = datapath::read_stats(&ctx.pins)?;
    let rules = datapath::read_rule_stats(&ctx.pins)?;
    let cfg = datapath::read_config(&ctx.pins)?;
    let now = datapath::now_ns();
    let flows = datapath::read_flows(&ctx.pins)?;
    let live = flows
        .iter()
        .filter(|f| !datapath::flow_expired(&cfg, &f.rec, now));
    let (mut est, mut half) = (0u32, 0u32);
    for f in live {
        if f.established_tier { est += 1 } else { half += 1 }
    }
    let mut prev = ctx.stats_prev.lock().unwrap();
    let delta = |cur: u64, old: Option<&u64>| match old {
        Some(o) if cur >= *o => cur - o,
        _ => cur, // counters were reset (maps recreated)
    };
    let mut counters = Vec::new();
    let mut cur_named = HashMap::new();
    for (i, n) in STAT_NAMES.iter() {
        let v = stats.get(i).copied().unwrap_or(0);
        if prev.2 {
            let d = delta(v, prev.0.get(*n));
            if d > 0 {
                counters.push(Counter {
                    name: n.to_string(),
                    value: d,
                });
            }
        }
        cur_named.insert(n.to_string(), v);
    }
    let mut hits = Vec::new();
    if prev.2 {
        for (id, v) in &rules {
            let d = delta(*v, prev.1.get(id));
            if d > 0 {
                hits.push(RuleHits {
                    rule_id: *id,
                    hits: d,
                });
            }
        }
    }
    *prev = (cur_named, rules, true);
    let b = StatsBatch {
        unix_time: unix_now(),
        counters,
        rules: hits,
        flows_established: est,
        flows_half_open: half,
        capacity_established: FLOWS_MAX,
        capacity_half_open: FLOWS_NEW_MAX,
    };
    Ok(Some(b))
}

const EVENTS_PER_BATCH: usize = 500;

fn event_batch(ctx: &Ctx) -> Option<EventBatch> {
    let rx = ctx.events.lock().unwrap();
    let mut evs = Vec::new();
    let mut suppressed = ctx.events_dropped.swap(0, Ordering::Relaxed);
    while let Ok(e) = rx.try_recv() {
        if evs.len() < EVENTS_PER_BATCH {
            evs.push(e);
        } else {
            suppressed += 1;
        }
    }
    if evs.is_empty() && suppressed == 0 {
        return None;
    }
    let names: HashMap<u32, String> = if evs.is_empty() {
        HashMap::new()
    } else {
        netinfo::interfaces()
            .unwrap_or_default()
            .into_iter()
            .map(|i| (i.ifindex, i.name))
            .collect()
    };
    let now_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    // Event times are monotonic nanoseconds; convert to wall-clock milliseconds.
    let mono_ms = datapath::now_ns() / 1_000_000;
    let events = evs
        .iter()
        .map(|e| PEvent {
            unix_ms: now_ms.saturating_sub(mono_ms.saturating_sub(e.ts_ns / 1_000_000)),
            kind: if e.kind == EV_REJECT { "reject" } else { "drop" }.into(),
            reason: crate::stat_name(e.reason).into(),
            rule_id: e.rule_id,
            ifname: names.get(&e.ifindex).cloned().unwrap_or_default(),
            proto: crate::proto_name(e.key.proto),
            src: crate::fmt_addr(&e.key.src),
            dst: crate::fmt_addr(&e.key.dst),
            sport: e.key.sport as u32,
            dport: e.key.dport as u32,
        })
        .collect();
    Some(EventBatch { events, suppressed })
}

// ---------------------------------------------------------------- policy + commit-confirm

async fn daemon(
    ctx: &Ctx,
    make: impl FnOnce(smpsc::Sender<Result<(), String>>) -> Ctl,
) -> Result<(), String> {
    let (tx, rx) = smpsc::channel();
    ctx.ctl
        .send(make(tx))
        .map_err(|_| "daemon loop is gone".to_string())?;
    tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(120)))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|_| "daemon did not answer".to_string())?
}

async fn report(ctx: &Ctx, r: LastResult, persist: bool) {
    if persist && let Err(e) = write_json(&ctx.paths.f("last_result.json"), &r) {
        error!("saving last result: {e:#}");
    }
    let tx = ctx.outbox.lock().unwrap().clone();
    if let Some(tx) = tx {
        let _ = tx
            .send(NodeMessage {
                msg: Some(node_message::Msg::ApplyResult((&r).into())),
            })
            .await;
        // Zones follow the policy: refresh what the console shows.
        let _ = tx.send(hello(&ctx.paths)).await;
    }
}

async fn policy_worker(ctx: Arc<Ctx>, mut rx: mpsc::Receiver<PolicyUpdate>) {
    while let Some(u) = rx.recv().await {
        handle_update(&ctx, u).await;
    }
}

async fn handle_update(ctx: &Ctx, u: PolicyUpdate) {
    let paths = &ctx.paths;
    let (pv, ph) = active_identity(paths);
    let result = |status: ApplyStatus, error: String, av: u64, ah: &str| LastResult {
        version_id: u.version_id,
        hash: u.hash.clone(),
        status: status as i32,
        error,
        active_version_id: av,
        active_hash: ah.to_string(),
    };
    let policy = match Policy::from_canonical(&u.policy_json, &u.hash).and_then(|p| compile(&p).map(|_| p)) {
        Ok(p) => p,
        Err(e) => {
            error!("rejected policy version {}: {e:#}", u.version_id);
            report(ctx, result(ApplyStatus::Failed, format!("{e:#}"), pv, &ph), true).await;
            return;
        }
    };

    // Remember how to go back before touching anything.
    let prev_text = fs::read_to_string(paths.policy()).ok();
    let save = || -> Result<()> {
        if let Some(t) = &prev_text {
            write_atomic(&paths.f("rollback.toml"), t.as_bytes())?;
        }
        write_json(
            &paths.f("pending.json"),
            &Pending {
                version_id: u.version_id,
                hash: u.hash.clone(),
                prev: Active {
                    version_id: pv,
                    hash: ph.clone(),
                },
                had_prev: prev_text.is_some(),
            },
        )
    };
    if let Err(e) = save() {
        report(
            ctx,
            result(
                ApplyStatus::Failed,
                format!("saving rollback point: {e:#}"),
                pv,
                &ph,
            ),
            true,
        )
        .await;
        return;
    }
    let clear = || {
        let _ = fs::remove_file(paths.f("pending.json"));
        let _ = fs::remove_file(paths.f("rollback.toml"));
    };

    if let Err(e) = daemon(ctx, |reply| Ctl::Apply {
        policy: Box::new(policy),
        reply,
    })
    .await
    {
        clear();
        error!("applying policy version {} failed: {e}", u.version_id);
        report(ctx, result(ApplyStatus::Failed, e, pv, &ph), true).await;
        return;
    }
    let _ = write_json(
        &paths.f("active.json"),
        &Active {
            version_id: u.version_id,
            hash: u.hash.clone(),
        },
    );
    info!(
        "applied policy version {}; confirming over a new connection (timeout {} s)",
        u.version_id, u.confirm_timeout_secs
    );
    report(
        ctx,
        result(ApplyStatus::Applied, String::new(), u.version_id, &u.hash),
        false,
    )
    .await;

    // Commit-confirm over a NEW connection, opened after the policy took effect.
    let deadline = Instant::now() + Duration::from_secs(u.confirm_timeout_secs.max(5) as u64);
    let reason = loop {
        let attempt = async {
            let cfg = config(paths)?;
            let ch = connect(paths, &cfg.addr).await?;
            let r = NodeClient::new(ch)
                .confirm(ConfirmRequest {
                    version_id: u.version_id,
                    hash: u.hash.clone(),
                })
                .await
                .map_err(|s| anyhow!("{}: {}", s.code(), s.message()))?
                .into_inner();
            Ok::<_, anyhow::Error>(r)
        };
        match tokio::time::timeout(Duration::from_secs(10), attempt).await {
            Ok(Ok(r)) if r.ok => {
                clear();
                info!("policy version {} confirmed", u.version_id);
                report(
                    ctx,
                    result(ApplyStatus::Confirmed, String::new(), u.version_id, &u.hash),
                    true,
                )
                .await;
                return;
            }
            Ok(Ok(r)) => break format!("console refused the confirmation: {}", r.reason),
            Ok(Err(e)) => warn!("confirm attempt failed: {e:#}"),
            Err(_) => warn!("confirm attempt timed out"),
        }
        if Instant::now() >= deadline {
            break format!(
                "could not confirm with the console over a new connection within {} s",
                u.confirm_timeout_secs
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    };

    warn!("rolling back policy version {}: {reason}", u.version_id);
    let restored = daemon(ctx, |reply| Ctl::Restore {
        toml: prev_text.clone(),
        reply,
    })
    .await;
    let (av, ah, err) = match restored {
        Ok(()) => {
            let _ = write_json(
                &paths.f("active.json"),
                &Active {
                    version_id: pv,
                    hash: ph.clone(),
                },
            );
            (pv, ph.clone(), reason)
        }
        Err(e) => {
            error!("rollback failed: {e}");
            (
                u.version_id,
                u.hash.clone(),
                format!("{reason}; rollback FAILED: {e}"),
            )
        }
    };
    clear();
    report(ctx, result(ApplyStatus::RolledBack, err, av, &ah), true).await;
}
