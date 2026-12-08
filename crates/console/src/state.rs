//! Shared console state and the registry of connected nodes.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use rustynail_proto::ConsoleMessage;
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tonic::Status;
use uuid::Uuid;

use crate::{ca::Ca, crypto::Sealer};

pub type AppState = Arc<App>;

pub struct App {
    pub db: PgPool,
    pub sealer: Sealer,
    pub ca: Ca,
    pub hub: Hub,
    pub login_limiter: RateLimiter,
}

pub type NodeTx = mpsc::Sender<Result<ConsoleMessage, Status>>;

struct Conn {
    id: u64,
    tx: NodeTx,
    cancel: CancellationToken,
}

/// Nodes with an open stream.
#[derive(Default)]
pub struct Hub {
    conns: Mutex<HashMap<Uuid, Conn>>,
    next: AtomicU64,
}

impl Hub {
    /// Registers a stream; an older stream from the same node is closed.
    pub fn register(&self, node: Uuid, tx: NodeTx) -> (u64, CancellationToken) {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let cancel = CancellationToken::new();
        let old = self.conns.lock().unwrap().insert(
            node,
            Conn {
                id,
                tx,
                cancel: cancel.clone(),
            },
        );
        if let Some(o) = old {
            o.cancel.cancel();
        }
        (id, cancel)
    }

    pub fn unregister(&self, node: Uuid, conn_id: u64) {
        let mut m = self.conns.lock().unwrap();
        if m.get(&node).is_some_and(|c| c.id == conn_id) {
            m.remove(&node);
        }
    }

    pub fn sender(&self, node: Uuid) -> Option<NodeTx> {
        self.conns.lock().unwrap().get(&node).map(|c| c.tx.clone())
    }

    pub fn disconnect(&self, node: Uuid) {
        if let Some(c) = self.conns.lock().unwrap().remove(&node) {
            c.cancel.cancel();
        }
    }

    pub fn online(&self, node: Uuid) -> bool {
        self.conns.lock().unwrap().contains_key(&node)
    }

    pub fn online_nodes(&self) -> Vec<Uuid> {
        self.conns.lock().unwrap().keys().copied().collect()
    }
}

/// Sliding-window attempt counter per client address.
pub struct RateLimiter {
    max: usize,
    window: Duration,
    hits: Mutex<HashMap<IpAddr, Vec<Instant>>>,
}

impl RateLimiter {
    pub fn new(max: usize, window: Duration) -> Self {
        RateLimiter {
            max,
            window,
            hits: Mutex::new(HashMap::new()),
        }
    }

    /// Records an attempt; false if the address is over the limit.
    pub fn check(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut m = self.hits.lock().unwrap();
        if m.len() > 10_000 {
            m.retain(|_, v| v.last().is_some_and(|t| now.duration_since(*t) < self.window));
        }
        let v = m.entry(ip).or_default();
        v.retain(|t| now.duration_since(*t) < self.window);
        if v.len() >= self.max {
            return false;
        }
        v.push(now);
        true
    }
}
