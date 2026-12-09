//! Reporting (metrics, rule hits, top blocked, events, alerts), audit log, settings.

use std::collections::{BTreeMap, HashMap};

use axum::{
    Extension, Json,
    extract::{Query, State},
};
use chrono::{DateTime, Duration, Utc};
use rustynail_policy::{Policy, flatten};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{ApiError, ApiResult, AuthUser};
use crate::{
    db::{self, Settings},
    state::AppState,
};

#[derive(Deserialize)]
pub struct RangeQ {
    /// 1h, 6h, 24h, 7d, 30d (default 24h)
    range: Option<String>,
    node: Option<Uuid>,
    names: Option<String>,
    limit: Option<i64>,
}

fn range(r: &Option<String>) -> ApiResult<Duration> {
    Ok(match r.as_deref().unwrap_or("24h") {
        "1h" => Duration::hours(1),
        "6h" => Duration::hours(6),
        "24h" => Duration::hours(24),
        "7d" => Duration::days(7),
        "30d" => Duration::days(30),
        "90d" => Duration::days(90),
        _ => return Err(ApiError::bad("range must be one of 1h, 6h, 24h, 7d, 30d, 90d")),
    })
}

/// Minute data for short ranges, hourly rollups for long ones.
fn table_for(d: Duration) -> (&'static str, &'static str) {
    if d <= Duration::hours(48) {
        ("metrics_1m", "1m")
    } else {
        ("metrics_1h", "1h")
    }
}

/// Totals per counter over the range, fleet-wide or for one node.
pub async fn summary(State(st): State<AppState>, Query(q): Query<RangeQ>) -> ApiResult<Json<Value>> {
    let d = range(&q.range)?;
    let (table, _) = table_for(d);
    let rows: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT name, sum(value)::bigint FROM {table}
          WHERE ts >= $1 AND ($2::uuid IS NULL OR node_id = $2) AND name NOT LIKE 'rule:%'
          GROUP BY name"
    )))
    .bind(Utc::now() - d)
    .bind(q.node)
    .fetch_all(&st.db)
    .await?;
    let counters: BTreeMap<String, i64> = rows.into_iter().collect();
    let blocked: i64 = counters
        .iter()
        .filter(|(k, _)| k.starts_with("blocked_"))
        .map(|(_, v)| v)
        .sum();
    let (total, revoked): (i64, i64) =
        sqlx::query_as("SELECT count(*), count(*) FILTER (WHERE revoked) FROM nodes")
            .fetch_one(&st.db)
            .await?;
    let online = st.hub.online_nodes().len();
    Ok(Json(json!({
        "range": q.range.as_deref().unwrap_or("24h"),
        "counters": counters,
        "blocked_total": blocked,
        "nodes": {"total": total, "revoked": revoked, "online": online},
    })))
}

/// Time series. `names` is a comma list of counter names; `blocked` is the sum
/// of all blocked_* counters. Default: rx_packets, forwarded_packets, blocked.
pub async fn series(State(st): State<AppState>, Query(q): Query<RangeQ>) -> ApiResult<Json<Value>> {
    let d = range(&q.range)?;
    let (table, res) = table_for(d);
    let names: Vec<String> = q
        .names
        .as_deref()
        .unwrap_or("rx_packets,forwarded_packets,blocked")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if names.is_empty() || names.len() > 20 {
        return Err(ApiError::bad("give 1-20 names"));
    }
    let rows: Vec<(DateTime<Utc>, String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT ts, CASE WHEN name LIKE 'blocked\\_%' AND 'blocked' = ANY($3) THEN 'blocked' ELSE name END AS n,
                sum(value)::bigint
           FROM {table}
          WHERE ts >= $1 AND ($2::uuid IS NULL OR node_id = $2)
            AND (name = ANY($3) OR ('blocked' = ANY($3) AND name LIKE 'blocked\\_%'))
          GROUP BY 1, 2 ORDER BY 1"
    )))
    .bind(Utc::now() - d)
    .bind(q.node)
    .bind(&names)
    .fetch_all(&st.db)
    .await?;
    let mut out: BTreeMap<String, Vec<(DateTime<Utc>, i64)>> =
        names.iter().map(|n| (n.clone(), Vec::new())).collect();
    for (ts, n, v) in rows {
        out.entry(n).or_default().push((ts, v));
    }
    Ok(Json(json!({"resolution": res, "series": out})))
}

/// Rule id -> name, from the latest version of every policy.
async fn rule_names(st: &AppState) -> ApiResult<HashMap<u32, String>> {
    let bodies: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT ON (policy_id) body FROM policy_versions ORDER BY policy_id, number DESC",
    )
    .fetch_all(&st.db)
    .await?;
    let mut m = HashMap::new();
    for b in bodies {
        if let Ok(p) = serde_json::from_str::<Policy>(&b)
            && let Ok(rules) = flatten(&p)
        {
            for r in rules {
                m.entry(r.id).or_insert(r.name);
            }
        }
    }
    Ok(m)
}

pub async fn rules(State(st): State<AppState>, Query(q): Query<RangeQ>) -> ApiResult<Json<Value>> {
    let d = range(&q.range)?;
    let (table, _) = table_for(d);
    let rows: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT name, sum(value)::bigint FROM {table}
          WHERE ts >= $1 AND ($2::uuid IS NULL OR node_id = $2) AND name LIKE 'rule:%'
          GROUP BY name ORDER BY 2 DESC"
    )))
    .bind(Utc::now() - d)
    .bind(q.node)
    .fetch_all(&st.db)
    .await?;
    let names = rule_names(&st).await?;
    let out: Vec<Value> = rows
        .into_iter()
        .filter_map(|(n, hits)| {
            let id: u32 = n.strip_prefix("rule:")?.parse().ok()?;
            Some(json!({"rule_id": id, "name": names.get(&id), "hits": hits}))
        })
        .collect();
    Ok(Json(json!({"rules": out})))
}

pub async fn top_blocked(State(st): State<AppState>, Query(q): Query<RangeQ>) -> ApiResult<Json<Value>> {
    let d = range(&q.range)?;
    let limit = q.limit.unwrap_or(10).clamp(1, 100);
    let since = Utc::now() - d;
    let sources: Vec<(String, i64)> = sqlx::query_as(
        "SELECT host(src), count(*) FROM events WHERE ts >= $1 AND ($2::uuid IS NULL OR node_id = $2)
          GROUP BY src ORDER BY 2 DESC LIMIT $3",
    )
    .bind(since)
    .bind(q.node)
    .bind(limit)
    .fetch_all(&st.db)
    .await?;
    let ports: Vec<(String, i32, i64)> = sqlx::query_as(
        "SELECT proto, dport, count(*) FROM events WHERE ts >= $1 AND ($2::uuid IS NULL OR node_id = $2)
          GROUP BY proto, dport ORDER BY 3 DESC LIMIT $3",
    )
    .bind(since)
    .bind(q.node)
    .bind(limit)
    .fetch_all(&st.db)
    .await?;
    Ok(Json(json!({
        "sources": sources.into_iter().map(|(s, c)| json!({"src": s, "count": c})).collect::<Vec<_>>(),
        "ports": ports.into_iter().map(|(p, port, c)| json!({"proto": p, "dport": port, "count": c})).collect::<Vec<_>>(),
        // Domains arrive with domain filtering (M5).
        "domains": [],
    })))
}

#[derive(Deserialize)]
pub struct EventQ {
    node: Option<Uuid>,
    kind: Option<String>,
    reason: Option<String>,
    /// Matches the source or destination address, or a network (CIDR).
    addr: Option<String>,
    src: Option<String>,
    dst: Option<String>,
    port: Option<i32>,
    rule: Option<i64>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    before_id: Option<i64>,
    limit: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct EventRow {
    id: i64,
    ts: DateTime<Utc>,
    node_id: Uuid,
    kind: String,
    reason: String,
    rule_id: i64,
    ifname: String,
    proto: String,
    src: String,
    dst: String,
    sport: i32,
    dport: i32,
}

fn net(s: &Option<String>) -> ApiResult<Option<String>> {
    match s.as_deref() {
        None | Some("") => Ok(None),
        Some(v) => {
            let ok = v.parse::<ipnet::IpNet>().is_ok() || v.parse::<std::net::IpAddr>().is_ok();
            if !ok {
                return Err(ApiError::bad(format!("{v:?} is not an address or network")));
            }
            Ok(Some(v.to_string()))
        }
    }
}

pub async fn events(State(st): State<AppState>, Query(q): Query<EventQ>) -> ApiResult<Json<Value>> {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let since = q.since.unwrap_or_else(|| Utc::now() - Duration::days(1));
    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT id, ts, node_id, kind, reason, rule_id, ifname, proto, host(src) AS src, host(dst) AS dst, sport, dport
           FROM events
          WHERE ts >= $1 AND ($2::timestamptz IS NULL OR ts <= $2)
            AND ($3::uuid IS NULL OR node_id = $3)
            AND ($4::text IS NULL OR kind = $4)
            AND ($5::text IS NULL OR reason = $5)
            AND ($6::inet IS NULL OR src <<= $6::inet OR dst <<= $6::inet)
            AND ($7::inet IS NULL OR src <<= $7::inet)
            AND ($8::inet IS NULL OR dst <<= $8::inet)
            AND ($9::int IS NULL OR sport = $9::int OR dport = $9::int)
            AND ($10::bigint IS NULL OR rule_id = $10)
            AND ($11::bigint IS NULL OR id < $11)
          ORDER BY ts DESC, id DESC LIMIT $12",
    )
    .bind(since)
    .bind(q.until)
    .bind(q.node)
    .bind(&q.kind)
    .bind(&q.reason)
    .bind(net(&q.addr)?)
    .bind(net(&q.src)?)
    .bind(net(&q.dst)?)
    .bind(q.port)
    .bind(q.rule)
    .bind(q.before_id)
    .bind(limit)
    .fetch_all(&st.db)
    .await?;
    Ok(Json(json!({"events": rows})))
}

/// Conditions that need attention: offline nodes, flow tables filling up,
/// deployments that failed or rolled back, nodes enforcing something else.
pub async fn alerts(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let s = db::settings(&st.db).await?;
    let rows: Vec<super::nodes::NodeRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{} WHERE NOT n.revoked",
        super::nodes::NODE_SELECT
    )))
    .fetch_all(&st.db)
    .await?;
    let mut out = Vec::new();
    for n in rows.into_iter().map(|n| super::nodes::finish(&st, n)) {
        if !n.online {
            out.push(json!({"node_id": n.id, "node": n.name, "kind": "offline", "since": n.last_seen}));
        }
        let pct = |used: i32, cap: i32| {
            if cap > 0 {
                used as i64 * 100 / cap as i64
            } else {
                0
            }
        };
        let est = pct(n.flows_established, n.capacity_established);
        let half = pct(n.flows_half_open, n.capacity_half_open);
        if est >= s.flow_alert_percent as i64 || half >= s.flow_alert_percent as i64 {
            out.push(json!({"node_id": n.id, "node": n.name, "kind": "flow_table",
                "established_percent": est, "half_open_percent": half}));
        }
        if n.deploy_state == "failed" || n.deploy_state == "rolled_back" {
            out.push(
                json!({"node_id": n.id, "node": n.name, "kind": format!("deploy_{}", n.deploy_state),
                "error": n.deploy_error, "deployment_id": n.deployment_id}),
            );
        }
        if n.drift {
            out.push(json!({"node_id": n.id, "node": n.name, "kind": "drift", "active_hash": n.active_hash}));
        }
        if n.cert_not_after
            .is_some_and(|t| t < Utc::now() + Duration::days(14))
        {
            out.push(json!({"node_id": n.id, "node": n.name, "kind": "certificate_expiring", "not_after": n.cert_not_after}));
        }
    }
    Ok(Json(json!({"alerts": out})))
}

#[derive(Deserialize)]
pub struct AuditQ {
    before_id: Option<i64>,
    limit: Option<i64>,
    action: Option<String>,
    username: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct AuditRow {
    id: i64,
    at: DateTime<Utc>,
    user_id: Option<i64>,
    username: Option<String>,
    ip: Option<String>,
    action: String,
    target: Option<String>,
    success: bool,
    detail: Value,
}

pub async fn audit_log(st: &AppState, q: &AuditQ) -> ApiResult<Vec<AuditRow>> {
    Ok(sqlx::query_as(
        "SELECT id, at, user_id, username, ip, action, target, success, detail FROM audit_log
          WHERE ($1::bigint IS NULL OR id < $1) AND ($2::text IS NULL OR action LIKE $2 || '%')
            AND ($3::text IS NULL OR username = $3)
          ORDER BY id DESC LIMIT $4",
    )
    .bind(q.before_id)
    .bind(&q.action)
    .bind(&q.username)
    .bind(q.limit.unwrap_or(100).clamp(1, 1000))
    .fetch_all(&st.db)
    .await?)
}

pub async fn audit(State(st): State<AppState>, Query(q): Query<AuditQ>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({"entries": audit_log(&st, &q).await?})))
}

pub async fn get_settings(State(st): State<AppState>) -> ApiResult<Json<Settings>> {
    Ok(Json(db::settings(&st.db).await?))
}

pub async fn put_settings(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Json(s): Json<Settings>,
) -> ApiResult<Json<Settings>> {
    s.validate().map_err(|e| ApiError::bad(e.to_string()))?;
    db::save_settings(&st.db, &s).await?;
    db::audit(
        &st.db,
        &u.actor(),
        "settings.update",
        None,
        true,
        serde_json::to_value(&s).unwrap_or_default(),
    )
    .await;
    Ok(Json(s))
}
