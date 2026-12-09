//! Policy rollout state per node, and ingestion of node reports.
//!
//! deploy_state: pending (deployment made, not sent) -> sent -> applied
//! (node enforcing, waiting to confirm) -> confirmed. Or failed (node could
//! not apply; it kept its previous policy) / rolled_back (could not confirm
//! over a new connection in time, so it went back by itself). Failed and
//! rolled-back versions are not pushed again until a new deployment.

use anyhow::Result;
use chrono::{TimeZone, Utc};
use rustynail_proto::{
    ApplyResult, ApplyStatus, ConsoleMessage, EventBatch, Hello, PolicyUpdate, StatsBatch, console_message,
};
use serde_json::json;
use uuid::Uuid;

use crate::state::AppState;

/// (desired_version_id, deploy_state, active_hash, confirm_timeout_secs, body, hash, revoked)
type DesiredRow = (
    Option<i64>,
    String,
    String,
    i32,
    Option<String>,
    Option<String>,
    bool,
);

/// Sends the desired policy if the node is online and has not had it yet.
pub async fn push_desired(st: &AppState, node: Uuid) -> Result<()> {
    let row: Option<DesiredRow> = sqlx::query_as(
        "SELECT n.desired_version_id, n.deploy_state, n.active_hash, n.confirm_timeout_secs, v.body, v.hash, n.revoked
           FROM nodes n LEFT JOIN policy_versions v ON v.id = n.desired_version_id WHERE n.id = $1",
    )
    .bind(node)
    .fetch_optional(&st.db)
    .await?;
    let Some((Some(vid), state, active_hash, timeout, Some(body), Some(hash), false)) = row else {
        return Ok(());
    };
    if state != "pending" {
        return Ok(());
    }
    if active_hash == hash {
        // Already enforcing exactly this policy and talking to us.
        set_state(st, node, vid, &["pending"], "confirmed", "").await?;
        return Ok(());
    }
    let Some(tx) = st.hub.sender(node) else {
        return Ok(()); // offline: sent when it connects
    };
    let msg = ConsoleMessage {
        msg: Some(console_message::Msg::Policy(PolicyUpdate {
            version_id: vid as u64,
            hash,
            policy_json: body,
            confirm_timeout_secs: timeout as u32,
        })),
    };
    if tx.send(Ok(msg)).await.is_ok() {
        set_state(st, node, vid, &["pending"], "sent", "").await?;
        log::info!("sent policy version {vid} to node {node}");
    }
    Ok(())
}

/// Moves the node's rollout state if it is still about version `vid` and in one of `from`.
async fn set_state(st: &AppState, node: Uuid, vid: i64, from: &[&str], to: &str, err: &str) -> Result<bool> {
    let from: Vec<String> = from.iter().map(|s| s.to_string()).collect();
    let r = sqlx::query(
        "UPDATE nodes SET deploy_state = $4, deploy_error = $5, deploy_updated_at = now()
          WHERE id = $1 AND desired_version_id = $2 AND deploy_state = ANY($3)",
    )
    .bind(node)
    .bind(vid)
    .bind(&from)
    .bind(to)
    .bind(err)
    .execute(&st.db)
    .await?;
    Ok(r.rows_affected() > 0)
}

async fn set_active(st: &AppState, node: Uuid, version_id: u64, hash: &str) -> Result<()> {
    sqlx::query(
        "UPDATE nodes SET active_hash = $3, last_seen = now(),
                active_version_id = (SELECT id FROM policy_versions WHERE id = $2 AND hash = $3)
          WHERE id = $1",
    )
    .bind(node)
    .bind(version_id as i64)
    .bind(hash)
    .execute(&st.db)
    .await?;
    Ok(())
}

async fn desired(st: &AppState, node: Uuid) -> Result<Option<(i64, String, String)>> {
    Ok(sqlx::query_as(
        "SELECT n.desired_version_id, n.deploy_state, v.hash FROM nodes n
           JOIN policy_versions v ON v.id = n.desired_version_id WHERE n.id = $1",
    )
    .bind(node)
    .fetch_optional(&st.db)
    .await?)
}

pub async fn on_hello(st: &AppState, node: Uuid, h: &Hello) -> Result<()> {
    let ifs: Vec<_> = h
        .interfaces
        .iter()
        .map(|i| json!({"name": i.name, "addrs": i.addrs, "zone": i.zone}))
        .collect();
    sqlx::query("UPDATE nodes SET hostname = $2, agent_version = $3, interfaces = $4, last_seen = now() WHERE id = $1")
        .bind(node)
        .bind(&h.hostname)
        .bind(&h.agent_version)
        .bind(serde_json::Value::Array(ifs))
        .execute(&st.db)
        .await?;
    set_active(st, node, h.active_version_id, &h.active_hash).await?;
    if let Some((vid, state, hash)) = desired(st, node).await? {
        let in_flight = state == "sent" || state == "applied";
        let lr = h.last_result.as_ref().filter(|r| r.version_id == vid as u64);
        match lr.map(|r| r.status()) {
            Some(ApplyStatus::Failed) if in_flight => {
                set_state(st, node, vid, &["sent", "applied"], "failed", &lr.unwrap().error).await?;
            }
            Some(ApplyStatus::RolledBack) if in_flight => {
                set_state(
                    st,
                    node,
                    vid,
                    &["sent", "applied"],
                    "rolled_back",
                    &lr.unwrap().error,
                )
                .await?;
            }
            _ if in_flight && h.active_hash != hash => {
                // The update never arrived (or the node restarted before applying): send again.
                set_state(st, node, vid, &["sent", "applied"], "pending", "").await?;
            }
            _ => {}
        }
    }
    push_desired(st, node).await
}

pub async fn on_apply_result(st: &AppState, node: Uuid, r: &ApplyResult) -> Result<()> {
    set_active(st, node, r.active_version_id, &r.active_hash).await?;
    let vid = r.version_id as i64;
    match r.status() {
        ApplyStatus::Applied => {
            set_state(st, node, vid, &["pending", "sent"], "applied", "").await?;
        }
        ApplyStatus::Confirmed => {
            set_state(st, node, vid, &["pending", "sent", "applied"], "confirmed", "").await?;
        }
        ApplyStatus::Failed => {
            set_state(st, node, vid, &["pending", "sent", "applied"], "failed", &r.error).await?;
        }
        ApplyStatus::RolledBack => {
            set_state(
                st,
                node,
                vid,
                &["pending", "sent", "applied"],
                "rolled_back",
                &r.error,
            )
            .await?;
        }
        ApplyStatus::Unspecified => {}
    }
    log::info!(
        "node {node}: version {} {:?} {}",
        r.version_id,
        r.status(),
        r.error
    );
    Ok(())
}

/// Commit-confirm, called by the node over a new connection.
pub async fn confirm(st: &AppState, node: Uuid, version_id: u64, hash: &str) -> Result<(bool, String)> {
    let Some((vid, state, want)) = desired(st, node).await? else {
        return Ok((false, "no deployment for this node".into()));
    };
    if vid as u64 != version_id || want != hash {
        return Ok((false, "not the version deployed to this node".into()));
    }
    if state == "confirmed" {
        return Ok((true, String::new()));
    }
    if set_state(st, node, vid, &["pending", "sent", "applied"], "confirmed", "").await? {
        set_active(st, node, version_id, hash).await?;
        log::info!("node {node} confirmed version {version_id}");
        return Ok((true, String::new()));
    }
    Ok((false, format!("deployment is {state}")))
}

pub async fn on_stats(st: &AppState, node: Uuid, s: &StatsBatch) -> Result<()> {
    let mut names = Vec::new();
    let mut values = Vec::new();
    for c in &s.counters {
        if c.value > 0 && c.name.len() <= 64 {
            names.push(c.name.clone());
            values.push(c.value.min(i64::MAX as u64) as i64);
        }
    }
    for r in &s.rules {
        if r.hits > 0 {
            names.push(format!("rule:{}", r.rule_id));
            values.push(r.hits.min(i64::MAX as u64) as i64);
        }
    }
    if !names.is_empty() {
        sqlx::query(
            "INSERT INTO metrics_1m (node_id, ts, name, value)
             SELECT $1, date_trunc('minute', now()), n, v FROM unnest($2::text[], $3::bigint[]) AS t(n, v)
             ON CONFLICT (node_id, ts, name) DO UPDATE SET value = metrics_1m.value + EXCLUDED.value",
        )
        .bind(node)
        .bind(&names)
        .bind(&values)
        .execute(&st.db)
        .await?;
    }
    sqlx::query(
        "UPDATE nodes SET last_seen = now(), flows_established = $2, flows_half_open = $3,
                capacity_established = $4, capacity_half_open = $5 WHERE id = $1",
    )
    .bind(node)
    .bind(s.flows_established as i32)
    .bind(s.flows_half_open as i32)
    .bind(s.capacity_established as i32)
    .bind(s.capacity_half_open as i32)
    .execute(&st.db)
    .await?;
    Ok(())
}

pub async fn on_events(st: &AppState, node: Uuid, b: &EventBatch) -> Result<()> {
    let now = Utc::now();
    let mut ts = Vec::new();
    let (mut kind, mut reason, mut ifname, mut proto, mut src, mut dst) = (
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let (mut rule, mut sport, mut dport) = (Vec::new(), Vec::new(), Vec::new());
    for e in b.events.iter().take(5000) {
        let (Ok(s), Ok(d)) = (
            e.src.parse::<std::net::IpAddr>(),
            e.dst.parse::<std::net::IpAddr>(),
        ) else {
            continue;
        };
        // Node clocks may be off; keep events inside the partitions that exist.
        let t = Utc
            .timestamp_millis_opt(e.unix_ms as i64)
            .single()
            .unwrap_or(now)
            .clamp(now - chrono::Duration::hours(1), now);
        ts.push(t);
        kind.push(e.kind.chars().take(16).collect::<String>());
        reason.push(e.reason.chars().take(64).collect::<String>());
        ifname.push(e.ifname.chars().take(32).collect::<String>());
        proto.push(e.proto.chars().take(8).collect::<String>());
        src.push(s.to_string());
        dst.push(d.to_string());
        rule.push(e.rule_id as i64);
        sport.push(e.sport.min(65535) as i32);
        dport.push(e.dport.min(65535) as i32);
    }
    if !ts.is_empty() {
        sqlx::query(
            "INSERT INTO events (ts, node_id, kind, reason, rule_id, ifname, proto, src, dst, sport, dport)
             SELECT t, $1, k, r, ru, i, p, s::inet, d::inet, sp, dp
               FROM unnest($2::timestamptz[], $3::text[], $4::text[], $5::bigint[], $6::text[], $7::text[],
                           $8::text[], $9::text[], $10::int[], $11::int[])
                    AS x(t, k, r, ru, i, p, s, d, sp, dp)",
        )
        .bind(node)
        .bind(&ts)
        .bind(&kind)
        .bind(&reason)
        .bind(&rule)
        .bind(&ifname)
        .bind(&proto)
        .bind(&src)
        .bind(&dst)
        .bind(&sport)
        .bind(&dport)
        .execute(&st.db)
        .await?;
    }
    if b.suppressed > 0 {
        sqlx::query(
            "INSERT INTO metrics_1m (node_id, ts, name, value) VALUES ($1, date_trunc('minute', now()), 'events_suppressed', $2)
             ON CONFLICT (node_id, ts, name) DO UPDATE SET value = metrics_1m.value + EXCLUDED.value",
        )
        .bind(node)
        .bind(b.suppressed.min(i64::MAX as u64) as i64)
        .execute(&st.db)
        .await?;
    }
    Ok(())
}
