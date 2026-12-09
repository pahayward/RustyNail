//! Deployments: send a published version to all nodes, a group, or one node.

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
use crate::{
    db::{self, audit},
    state::AppState,
    sync,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// all, group or node
    kind: String,
    id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateReq {
    version_id: i64,
    target: Target,
    /// Seconds a node waits to confirm over a new connection before it rolls back.
    confirm_timeout_secs: Option<u32>,
}

pub async fn create(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Json(r): Json<CreateReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let settings = db::settings(&st.db).await?;
    let timeout = r
        .confirm_timeout_secs
        .unwrap_or(settings.default_confirm_timeout_secs);
    if !(5..=3600).contains(&timeout) {
        return Err(ApiError::bad("confirm_timeout_secs must be between 5 and 3600"));
    }
    let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM policy_versions WHERE id = $1")
        .bind(r.version_id)
        .fetch_optional(&st.db)
        .await?;
    if exists.is_none() {
        return Err(ApiError::bad("no such policy version"));
    }
    let nodes: Vec<Uuid> = match (r.target.kind.as_str(), &r.target.id) {
        ("all", None) => {
            sqlx::query_scalar("SELECT id FROM nodes WHERE NOT revoked")
                .fetch_all(&st.db)
                .await?
        }
        ("group", Some(g)) => {
            let g: i64 = g
                .parse()
                .map_err(|_| ApiError::bad("group id must be a number"))?;
            sqlx::query_scalar("SELECT id FROM nodes WHERE group_id = $1 AND NOT revoked")
                .bind(g)
                .fetch_all(&st.db)
                .await?
        }
        ("node", Some(n)) => {
            let n: Uuid = n.parse().map_err(|_| ApiError::bad("node id must be a UUID"))?;
            sqlx::query_scalar("SELECT id FROM nodes WHERE id = $1 AND NOT revoked")
                .bind(n)
                .fetch_all(&st.db)
                .await?
        }
        _ => {
            return Err(ApiError::bad(
                "target must be {kind: all} or {kind: group|node, id}",
            ));
        }
    };
    if nodes.is_empty() {
        return Err(ApiError::bad("the target has no (unrevoked) nodes"));
    }
    let mut tx = st.db.begin().await?;
    let did: i64 = sqlx::query_scalar(
        "INSERT INTO deployments (version_id, target_kind, target_id, confirm_timeout_secs, node_ids, created_by)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(r.version_id)
    .bind(&r.target.kind)
    .bind(&r.target.id)
    .bind(timeout as i32)
    .bind(&nodes)
    .bind(&u.username)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE nodes SET desired_version_id = $1, deploy_state = 'pending', deploy_error = '',
                deploy_updated_at = now(), deployment_id = $2, confirm_timeout_secs = $3
          WHERE id = ANY($4)",
    )
    .bind(r.version_id)
    .bind(did)
    .bind(timeout as i32)
    .bind(&nodes)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    audit(
        &st.db,
        &u.actor(),
        "deployment.create",
        Some(format!("deployment:{did}")),
        true,
        json!({"version_id": r.version_id, "target": {"kind": r.target.kind, "id": r.target.id}, "nodes": nodes}),
    )
    .await;
    for n in &nodes {
        if let Err(e) = sync::push_desired(&st, *n).await {
            log::warn!("pushing policy to node {n}: {e:#}");
        }
    }
    Ok((StatusCode::CREATED, Json(json!({"id": did, "nodes": nodes}))))
}

#[derive(Serialize, sqlx::FromRow)]
pub struct DeploymentRow {
    id: i64,
    version_id: i64,
    policy_id: i64,
    policy_name: String,
    version_number: i32,
    target_kind: String,
    target_id: Option<String>,
    confirm_timeout_secs: i32,
    node_ids: Vec<Uuid>,
    created_by: Option<String>,
    created_at: DateTime<Utc>,
}

const DEPLOY_SELECT: &str = "
    SELECT d.id, d.version_id, v.policy_id, p.name AS policy_name, v.number AS version_number,
           d.target_kind, d.target_id, d.confirm_timeout_secs, d.node_ids, d.created_by, d.created_at
      FROM deployments d JOIN policy_versions v ON v.id = d.version_id JOIN policies p ON p.id = v.policy_id";

pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Vec<DeploymentRow>>> {
    Ok(Json(
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{DEPLOY_SELECT} ORDER BY d.id DESC LIMIT 200"
        )))
        .fetch_all(&st.db)
        .await?,
    ))
}

/// (id, name, deployment_id, deploy_state, deploy_error, deploy_updated_at)
type NodeDeployRow = (Uuid, String, Option<i64>, String, String, Option<DateTime<Utc>>);

/// The deployment and, per node, how far it got. A node that has since been
/// given a newer deployment shows "superseded".
pub async fn get_one(State(st): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let d: DeploymentRow = sqlx::query_as(sqlx::AssertSqlSafe(format!("{DEPLOY_SELECT} WHERE d.id = $1")))
        .bind(id)
        .fetch_one(&st.db)
        .await?;
    let rows: Vec<NodeDeployRow> = sqlx::query_as(
        "SELECT id, name, deployment_id, deploy_state, deploy_error, deploy_updated_at FROM nodes WHERE id = ANY($1)",
    )
    .bind(&d.node_ids)
    .fetch_all(&st.db)
    .await?;
    let nodes: Vec<Value> = rows
        .into_iter()
        .map(|(nid, name, dep, state, err, at)| {
            let state = if dep == Some(id) { state } else { "superseded".into() };
            json!({"node_id": nid, "name": name, "state": state, "error": err, "updated_at": at, "online": st.hub.online(nid)})
        })
        .collect();
    Ok(Json(json!({"deployment": d, "nodes": nodes})))
}
