//! Policies: draft, diff, publish, version history, restore, packet simulator.

use std::net::IpAddr;

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use rustynail_common::{
    ACTION_ALLOW, ACTION_DENY, ACTION_REJECT, PROTO_TCP, PROTO_UDP, ZONE_NODE, ZONE_UNKNOWN,
};
use rustynail_policy::{PacketMeta, Policy, addr16, compile, model::parse_proto, reference_eval};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiError, ApiResult, AuthUser};
use crate::{db::audit, state::AppState};

/// Structural parse, then full validation (including compile limits).
fn check(p: &Policy) -> Vec<String> {
    let mut errs = Vec::new();
    if let Err(e) = p.validate() {
        errs.push(format!("{e:#}"));
    } else if let Err(e) = compile(p) {
        errs.push(format!("{e:#}"));
    }
    errs
}

fn policy_from_value(v: Value) -> ApiResult<Policy> {
    serde_json::from_value(v).map_err(|e| ApiError::bad(format!("draft does not parse: {e}")))
}

#[derive(Serialize, sqlx::FromRow)]
pub struct PolicyRow {
    id: i64,
    name: String,
    draft_updated_at: DateTime<Utc>,
    draft_updated_by: Option<String>,
    created_at: DateTime<Utc>,
    latest_version: Option<i32>,
    latest_version_id: Option<i64>,
}

const POLICY_SELECT: &str = "
    SELECT p.id, p.name, p.draft_updated_at, p.draft_updated_by, p.created_at,
           (SELECT max(number) FROM policy_versions v WHERE v.policy_id = p.id) AS latest_version,
           (SELECT id FROM policy_versions v WHERE v.policy_id = p.id ORDER BY number DESC LIMIT 1) AS latest_version_id
      FROM policies p";

pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Vec<PolicyRow>>> {
    Ok(Json(
        sqlx::query_as(sqlx::AssertSqlSafe(format!("{POLICY_SELECT} ORDER BY p.name")))
            .fetch_all(&st.db)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateReq {
    name: String,
    /// Initial draft as TOML (optional).
    toml: Option<String>,
}

fn check_name(n: &str) -> ApiResult<()> {
    if n.trim().is_empty() || n.len() > 100 {
        return Err(ApiError::bad("name must be 1-100 characters"));
    }
    Ok(())
}

pub async fn create(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Json(r): Json<CreateReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    check_name(&r.name)?;
    let p = match &r.toml {
        Some(t) => {
            toml::from_str::<Policy>(t).map_err(|e| ApiError::bad(format!("TOML does not parse: {e}")))?
        }
        None => Policy::default(),
    };
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO policies (name, draft, draft_updated_by) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(&r.name)
    .bind(serde_json::to_value(&p).map_err(anyhow::Error::from)?)
    .bind(&u.username)
    .fetch_one(&st.db)
    .await?;
    audit(
        &st.db,
        &u.actor(),
        "policy.create",
        Some(format!("policy:{id}")),
        true,
        json!({"name": r.name}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

pub async fn get_one(State(st): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let row: PolicyRow = sqlx::query_as(sqlx::AssertSqlSafe(format!("{POLICY_SELECT} WHERE p.id = $1")))
        .bind(id)
        .fetch_one(&st.db)
        .await?;
    let draft: Value = sqlx::query_scalar("SELECT draft FROM policies WHERE id = $1")
        .bind(id)
        .fetch_one(&st.db)
        .await?;
    let p = policy_from_value(draft)?;
    let errors = check(&p);
    Ok(Json(json!({
        "policy": row,
        "draft": p,
        "draft_toml": p.to_toml(),
        "draft_hash": p.hash(),
        "valid": errors.is_empty(),
        "errors": errors,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameReq {
    name: String,
}

pub async fn rename(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(r): Json<RenameReq>,
) -> ApiResult<Json<Value>> {
    check_name(&r.name)?;
    let res = sqlx::query("UPDATE policies SET name = $2 WHERE id = $1")
        .bind(id)
        .bind(&r.name)
        .execute(&st.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    audit(
        &st.db,
        &u.actor(),
        "policy.rename",
        Some(format!("policy:{id}")),
        true,
        json!({"name": r.name}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

/// Only policies without published versions can be deleted (history stays).
pub async fn remove(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let res = sqlx::query("DELETE FROM policies WHERE id = $1")
        .bind(id)
        .execute(&st.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    audit(
        &st.db,
        &u.actor(),
        "policy.delete",
        Some(format!("policy:{id}")),
        true,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftReq {
    /// Either the policy as TOML text...
    toml: Option<String>,
    /// ...or as JSON (the policy crate's model).
    policy: Option<Value>,
}

pub async fn save_draft(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(r): Json<DraftReq>,
) -> ApiResult<Json<Value>> {
    let p = match (r.toml, r.policy) {
        (Some(t), None) => {
            toml::from_str::<Policy>(&t).map_err(|e| ApiError::bad(format!("TOML does not parse: {e}")))?
        }
        (None, Some(v)) => policy_from_value(v)?,
        _ => return Err(ApiError::bad("send exactly one of toml or policy")),
    };
    let res = sqlx::query(
        "UPDATE policies SET draft = $2, draft_updated_at = now(), draft_updated_by = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(serde_json::to_value(&p).map_err(anyhow::Error::from)?)
    .bind(&u.username)
    .execute(&st.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    let errors = check(&p);
    audit(
        &st.db,
        &u.actor(),
        "policy.draft",
        Some(format!("policy:{id}")),
        true,
        json!({"hash": p.hash(), "valid": errors.is_empty()}),
    )
    .await;
    Ok(Json(
        json!({"valid": errors.is_empty(), "errors": errors, "draft_hash": p.hash()}),
    ))
}

async fn latest_version(st: &AppState, policy_id: i64) -> ApiResult<Option<(i64, i32, String, String)>> {
    Ok(sqlx::query_as(
        "SELECT id, number, body, hash FROM policy_versions WHERE policy_id = $1 ORDER BY number DESC LIMIT 1",
    )
    .bind(policy_id)
    .fetch_optional(&st.db)
    .await?)
}

/// Unified diff of the latest published version against the draft (TOML).
pub async fn diff(State(st): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let draft: Value = sqlx::query_scalar("SELECT draft FROM policies WHERE id = $1")
        .bind(id)
        .fetch_one(&st.db)
        .await?;
    let draft = policy_from_value(draft)?;
    let (from_label, old) = match latest_version(&st, id).await? {
        Some((_, n, body, _)) => {
            let p: Policy = serde_json::from_str(&body).map_err(anyhow::Error::from)?;
            (format!("version {n}"), p.to_toml())
        }
        None => ("(nothing published)".to_string(), String::new()),
    };
    let new = draft.to_toml();
    let text = similar::TextDiff::from_lines(&old, &new)
        .unified_diff()
        .context_radius(3)
        .header(&from_label, "draft")
        .to_string();
    Ok(Json(
        json!({"from": from_label, "changed": old != new, "diff": text}),
    ))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PublishReq {
    #[serde(default)]
    comment: String,
}

pub async fn publish(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
    body: Option<Json<PublishReq>>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let comment = body.map(|b| b.0.comment).unwrap_or_default();
    if comment.len() > 500 {
        return Err(ApiError::bad("comment is too long"));
    }
    let mut tx = st.db.begin().await?;
    let draft: Value = sqlx::query_scalar("SELECT draft FROM policies WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    let p = policy_from_value(draft)?;
    let errors = check(&p);
    if !errors.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("draft is not valid: {}", errors.join("; ")),
        ));
    }
    let body = p.canonical_json();
    let hash = p.hash();
    let last: Option<(i32, String)> = sqlx::query_as(
        "SELECT number, hash FROM policy_versions WHERE policy_id = $1 ORDER BY number DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    if last.as_ref().is_some_and(|(_, h)| *h == hash) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "draft is identical to the latest version",
        ));
    }
    let number = last.map_or(1, |(n, _)| n + 1);
    let vid: i64 = sqlx::query_scalar(
        "INSERT INTO policy_versions (policy_id, number, body, hash, comment, created_by)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(id)
    .bind(number)
    .bind(&body)
    .bind(&hash)
    .bind(&comment)
    .bind(&u.username)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    audit(
        &st.db,
        &u.actor(),
        "policy.publish",
        Some(format!("policy:{id}")),
        true,
        json!({"version_id": vid, "number": number, "hash": hash, "comment": comment}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"version_id": vid, "number": number, "hash": hash})),
    ))
}

#[derive(Serialize, sqlx::FromRow)]
pub struct VersionRow {
    id: i64,
    policy_id: i64,
    number: i32,
    hash: String,
    comment: String,
    created_by: Option<String>,
    created_at: DateTime<Utc>,
    nodes_active: i64,
}

pub async fn versions(State(st): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Vec<VersionRow>>> {
    Ok(Json(
        sqlx::query_as(
            "SELECT v.id, v.policy_id, v.number, v.hash, v.comment, v.created_by, v.created_at,
                    (SELECT count(*) FROM nodes n WHERE n.active_version_id = v.id) AS nodes_active
               FROM policy_versions v WHERE v.policy_id = $1 ORDER BY v.number DESC",
        )
        .bind(id)
        .fetch_all(&st.db)
        .await?,
    ))
}

pub async fn version(State(st): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let (policy_id, number, body, hash, comment, created_by, created_at): (
        i64,
        i32,
        String,
        String,
        String,
        Option<String>,
        DateTime<Utc>,
    ) = sqlx::query_as(
        "SELECT policy_id, number, body, hash, comment, created_by, created_at FROM policy_versions WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await?;
    let p: Policy = serde_json::from_str(&body).map_err(anyhow::Error::from)?;
    Ok(Json(json!({
        "id": id, "policy_id": policy_id, "number": number, "hash": hash, "comment": comment,
        "created_by": created_by, "created_at": created_at, "policy": p, "toml": p.to_toml(),
    })))
}

/// Copies a version back into its policy's draft (publish it to roll back).
pub async fn restore(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let (policy_id, body): (i64, String) =
        sqlx::query_as("SELECT policy_id, body FROM policy_versions WHERE id = $1")
            .bind(id)
            .fetch_one(&st.db)
            .await?;
    let v: Value = serde_json::from_str(&body).map_err(anyhow::Error::from)?;
    sqlx::query(
        "UPDATE policies SET draft = $2, draft_updated_at = now(), draft_updated_by = $3 WHERE id = $1",
    )
    .bind(policy_id)
    .bind(v)
    .bind(&u.username)
    .execute(&st.db)
    .await?;
    audit(
        &st.db,
        &u.actor(),
        "policy.restore",
        Some(format!("policy:{policy_id}")),
        true,
        json!({"version_id": id}),
    )
    .await;
    Ok(Json(json!({"ok": true, "policy_id": policy_id})))
}

// ---------------------------------------------------------------- simulator

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimReq {
    /// Evaluate this policy's draft...
    policy_id: Option<i64>,
    /// ...or this published version.
    version_id: Option<i64>,
    src: IpAddr,
    dst: IpAddr,
    #[serde(default = "default_proto")]
    proto: String,
    #[serde(default)]
    sport: u16,
    #[serde(default)]
    dport: u16,
    in_zone: Option<String>,
    out_zone: Option<String>,
}

fn default_proto() -> String {
    "tcp".into()
}

/// "Test a packet": the same evaluator the node uses, plus the kernel-table
/// simulation, which must agree.
pub async fn simulate(State(st): State<AppState>, Json(r): Json<SimReq>) -> ApiResult<Json<Value>> {
    let p: Policy = match (r.policy_id, r.version_id) {
        (Some(id), None) => {
            let v: Value = sqlx::query_scalar("SELECT draft FROM policies WHERE id = $1")
                .bind(id)
                .fetch_one(&st.db)
                .await?;
            policy_from_value(v)?
        }
        (None, Some(id)) => {
            let body: String = sqlx::query_scalar("SELECT body FROM policy_versions WHERE id = $1")
                .bind(id)
                .fetch_one(&st.db)
                .await?;
            serde_json::from_str(&body).map_err(anyhow::Error::from)?
        }
        _ => return Err(ApiError::bad("give exactly one of policy_id or version_id")),
    };
    p.validate()
        .map_err(|e| ApiError::bad(format!("policy is not valid: {e:#}")))?;
    let c = compile(&p).map_err(|e| ApiError::bad(format!("policy does not compile: {e:#}")))?;
    let zone = |z: &Option<String>| -> ApiResult<u8> {
        Ok(match z.as_deref() {
            None | Some("") => ZONE_UNKNOWN,
            Some("node") => ZONE_NODE,
            Some(n) => *c
                .zone_ids
                .get(n)
                .ok_or_else(|| ApiError::bad(format!("unknown zone {n}")))?,
        })
    };
    let proto = parse_proto(&r.proto)
        .map_err(|e| ApiError::bad(e.to_string()))?
        .unwrap_or(0);
    if r.src.is_ipv4() != r.dst.is_ipv4() {
        return Err(ApiError::bad(
            "source and destination must be the same IP version",
        ));
    }
    let pkt = PacketMeta {
        src: addr16(r.src),
        dst: addr16(r.dst),
        proto,
        has_ports: proto == PROTO_TCP || proto == PROTO_UDP,
        sport: r.sport,
        dport: r.dport,
        in_zone: zone(&r.in_zone)?,
        out_zone: zone(&r.out_zone)?,
    };
    let reference = reference_eval(&c.rules, &pkt);
    let kernel = c.lookup(&pkt);
    if reference != kernel {
        return Err(anyhow::anyhow!("evaluators disagree: {reference:?} vs {kernel:?}").into());
    }
    Ok(Json(match reference {
        Some((a, id)) => {
            let rule = c.rules.iter().find(|x| x.id == id);
            json!({
                "action": match a { ACTION_ALLOW => "allow", ACTION_DENY => "deny", ACTION_REJECT => "reject", _ => "none" },
                "rule_id": id,
                "rule_name": rule.map(|x| x.name.clone()),
                "default": false,
            })
        }
        None => json!({"action": "deny", "rule_id": null, "rule_name": null, "default": true}),
    }))
}
