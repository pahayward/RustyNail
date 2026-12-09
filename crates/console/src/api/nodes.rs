//! Nodes, node groups and join tokens.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{ApiError, ApiResult, AuthUser};
use crate::{crypto, db::audit, state::AppState};

#[derive(Serialize, sqlx::FromRow)]
pub struct NodeRow {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub group_id: Option<i64>,
    pub group_name: Option<String>,
    pub agent_version: String,
    pub enrolled_at: DateTime<Utc>,
    pub last_seen: Option<DateTime<Utc>>,
    pub revoked: bool,
    pub interfaces: Value,
    pub active_version_id: Option<i64>,
    pub active_hash: String,
    pub desired_version_id: Option<i64>,
    pub desired_hash: Option<String>,
    pub deploy_state: String,
    pub deploy_error: String,
    pub deploy_updated_at: Option<DateTime<Utc>>,
    pub deployment_id: Option<i64>,
    pub flows_established: i32,
    pub flows_half_open: i32,
    pub capacity_established: i32,
    pub capacity_half_open: i32,
    pub cert_not_after: Option<DateTime<Utc>>,
    #[sqlx(skip)]
    pub online: bool,
    /// Enforcing something other than what was deployed to it.
    #[sqlx(skip)]
    pub drift: bool,
}

pub const NODE_SELECT: &str = "
    SELECT n.id, n.name, n.hostname, n.group_id, g.name AS group_name, n.agent_version, n.enrolled_at,
           n.last_seen, n.revoked, n.interfaces, n.active_version_id, n.active_hash, n.desired_version_id,
           v.hash AS desired_hash, n.deploy_state, n.deploy_error, n.deploy_updated_at, n.deployment_id,
           n.flows_established, n.flows_half_open, n.capacity_established, n.capacity_half_open,
           (SELECT max(not_after) FROM node_certs c WHERE c.node_id = n.id AND NOT c.revoked) AS cert_not_after
      FROM nodes n
      LEFT JOIN node_groups g ON g.id = n.group_id
      LEFT JOIN policy_versions v ON v.id = n.desired_version_id";

pub fn finish(st: &AppState, mut n: NodeRow) -> NodeRow {
    n.online = st.hub.online(n.id);
    n.drift = n.deploy_state == "confirmed" && n.desired_hash.as_deref().is_some_and(|h| h != n.active_hash);
    n
}

pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Vec<NodeRow>>> {
    let rows: Vec<NodeRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!("{NODE_SELECT} ORDER BY n.name")))
        .fetch_all(&st.db)
        .await?;
    Ok(Json(rows.into_iter().map(|n| finish(&st, n)).collect()))
}

pub async fn get_one(State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<NodeRow>> {
    let n: NodeRow = sqlx::query_as(sqlx::AssertSqlSafe(format!("{NODE_SELECT} WHERE n.id = $1")))
        .bind(id)
        .fetch_one(&st.db)
        .await?;
    Ok(Json(finish(&st, n)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateNode {
    name: Option<String>,
    /// Some(None) removes the node from its group.
    #[serde(default, with = "double_option")]
    group_id: Option<Option<i64>>,
}

mod double_option {
    use serde::{Deserialize, Deserializer};
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
        Ok(Some(Option::deserialize(d)?))
    }
}

fn check_name(n: &str) -> ApiResult<()> {
    if n.trim().is_empty() || n.len() > 100 {
        return Err(ApiError::bad("name must be 1-100 characters"));
    }
    Ok(())
}

pub async fn update(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<Uuid>,
    Json(r): Json<UpdateNode>,
) -> ApiResult<Json<Value>> {
    if let Some(n) = &r.name {
        check_name(n)?;
    }
    let res = sqlx::query(
        "UPDATE nodes SET name = COALESCE($2, name),
                group_id = CASE WHEN $3 THEN $4 ELSE group_id END WHERE id = $1",
    )
    .bind(id)
    .bind(&r.name)
    .bind(r.group_id.is_some())
    .bind(r.group_id.flatten())
    .execute(&st.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    audit(
        &st.db,
        &u.actor(),
        "node.update",
        Some(format!("node:{id}")),
        true,
        json!({"name": r.name, "group_id": r.group_id}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

/// Revokes the node's certificates and closes its stream. The node keeps
/// enforcing its last policy; it can rejoin only with a new join token.
pub async fn revoke(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let res = sqlx::query("UPDATE nodes SET revoked = TRUE WHERE id = $1")
        .bind(id)
        .execute(&st.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    sqlx::query("UPDATE node_certs SET revoked = TRUE WHERE node_id = $1")
        .bind(id)
        .execute(&st.db)
        .await?;
    st.hub.disconnect(id);
    audit(
        &st.db,
        &u.actor(),
        "node.revoke",
        Some(format!("node:{id}")),
        true,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

pub async fn remove(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    st.hub.disconnect(id);
    let res = sqlx::query("DELETE FROM nodes WHERE id = $1")
        .bind(id)
        .execute(&st.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    audit(
        &st.db,
        &u.actor(),
        "node.delete",
        Some(format!("node:{id}")),
        true,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

// ---------------------------------------------------------------- groups

#[derive(Serialize, sqlx::FromRow)]
pub struct GroupRow {
    id: i64,
    name: String,
    created_at: DateTime<Utc>,
    nodes: i64,
}

pub async fn groups(State(st): State<AppState>) -> ApiResult<Json<Vec<GroupRow>>> {
    Ok(Json(
        sqlx::query_as(
            "SELECT g.id, g.name, g.created_at, (SELECT count(*) FROM nodes n WHERE n.group_id = g.id) AS nodes
               FROM node_groups g ORDER BY g.name",
        )
        .fetch_all(&st.db)
        .await?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupReq {
    name: String,
}

pub async fn create_group(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Json(r): Json<GroupReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    check_name(&r.name)?;
    let id: i64 = sqlx::query_scalar("INSERT INTO node_groups (name) VALUES ($1) RETURNING id")
        .bind(&r.name)
        .fetch_one(&st.db)
        .await?;
    audit(
        &st.db,
        &u.actor(),
        "group.create",
        Some(format!("group:{id}")),
        true,
        json!({"name": r.name}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

pub async fn rename_group(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(r): Json<GroupReq>,
) -> ApiResult<Json<Value>> {
    check_name(&r.name)?;
    let res = sqlx::query("UPDATE node_groups SET name = $2 WHERE id = $1")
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
        "group.rename",
        Some(format!("group:{id}")),
        true,
        json!({"name": r.name}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

pub async fn delete_group(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let res = sqlx::query("DELETE FROM node_groups WHERE id = $1")
        .bind(id)
        .execute(&st.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    audit(
        &st.db,
        &u.actor(),
        "group.delete",
        Some(format!("group:{id}")),
        true,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

// ---------------------------------------------------------------- join tokens

#[derive(Serialize, sqlx::FromRow)]
pub struct TokenRow {
    id: i64,
    description: String,
    group_id: Option<i64>,
    created_by: Option<String>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
    node_id: Option<Uuid>,
}

pub async fn tokens(State(st): State<AppState>) -> ApiResult<Json<Vec<TokenRow>>> {
    Ok(Json(
        sqlx::query_as(
            "SELECT id, description, group_id, created_by, created_at, expires_at, used_at, node_id
               FROM join_tokens ORDER BY created_at DESC LIMIT 200",
        )
        .fetch_all(&st.db)
        .await?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenReq {
    #[serde(default)]
    description: String,
    group_id: Option<i64>,
    /// Hours until the token expires (default 24, at most 720).
    ttl_hours: Option<u32>,
}

pub async fn create_token(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Json(r): Json<TokenReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let ttl = r.ttl_hours.unwrap_or(24);
    if !(1..=720).contains(&ttl) {
        return Err(ApiError::bad("ttl_hours must be between 1 and 720"));
    }
    if r.description.len() > 200 {
        return Err(ApiError::bad("description is too long"));
    }
    let secret = crypto::random_token();
    let token = format!(
        "{}.{}.{}",
        rustynail_proto::TOKEN_PREFIX,
        secret,
        st.ca.fingerprint
    );
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO join_tokens (token_hash, description, group_id, created_by, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(hours => $5)) RETURNING id",
    )
    .bind(crypto::sha256_hex(secret.as_bytes()))
    .bind(&r.description)
    .bind(r.group_id)
    .bind(&u.username)
    .bind(ttl as i32)
    .fetch_one(&st.db)
    .await?;
    audit(
        &st.db,
        &u.actor(),
        "join_token.create",
        Some(format!("join_token:{id}")),
        true,
        json!({"description": r.description, "group_id": r.group_id, "ttl_hours": ttl}),
    )
    .await;
    // The token is shown once; only its hash is stored.
    Ok((StatusCode::CREATED, Json(json!({"id": id, "token": token}))))
}

pub async fn delete_token(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let res = sqlx::query("DELETE FROM join_tokens WHERE id = $1")
        .bind(id)
        .execute(&st.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    audit(
        &st.db,
        &u.actor(),
        "join_token.delete",
        Some(format!("join_token:{id}")),
        true,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}
