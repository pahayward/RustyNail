//! User management (admins only).

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiError, ApiResult, AuthUser};
use crate::{crypto, db::audit, state::AppState};

pub fn check_username(u: &str) -> ApiResult<()> {
    let ok = (1..=64).contains(&u.len())
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b));
    if !ok {
        return Err(ApiError::bad(
            "username must be 1-64 characters: letters, digits, . _ - @",
        ));
    }
    Ok(())
}

fn check_role(r: &str) -> ApiResult<()> {
    if r != "admin" && r != "readonly" {
        return Err(ApiError::bad("role must be admin or readonly"));
    }
    Ok(())
}

#[derive(Serialize, sqlx::FromRow)]
pub struct UserRow {
    id: i64,
    username: String,
    role: String,
    disabled: bool,
    totp_enabled: bool,
    locked_until: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

pub async fn list(State(st): State<AppState>) -> ApiResult<Json<Vec<UserRow>>> {
    Ok(Json(
        sqlx::query_as(
            "SELECT id, username, role, disabled, totp_enabled, locked_until, created_at FROM users ORDER BY username",
        )
        .fetch_all(&st.db)
        .await?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateReq {
    username: String,
    password: String,
    role: String,
}

pub async fn create(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Json(r): Json<CreateReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    check_username(&r.username)?;
    check_role(&r.role)?;
    crypto::check_password_strength(&r.password).map_err(|e| ApiError::bad(e.to_string()))?;
    let h = crypto::hash_password(&r.password)?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(&r.username)
    .bind(h)
    .bind(&r.role)
    .fetch_one(&st.db)
    .await?;
    audit(
        &st.db,
        &u.actor(),
        "user.create",
        Some(format!("user:{id}")),
        true,
        json!({"username": r.username, "role": r.role}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateReq {
    role: Option<String>,
    disabled: Option<bool>,
    password: Option<String>,
    /// Clears a lockout after failed sign-ins.
    unlock: Option<bool>,
}

/// Refuses changes that would leave no enabled admin.
async fn keep_an_admin(st: &AppState, id: i64, role: Option<&str>, disabled: Option<bool>) -> ApiResult<()> {
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE role = 'admin' AND NOT disabled AND id <> $1")
            .bind(id)
            .fetch_one(&st.db)
            .await?;
    let (cur_role, cur_dis): (String, bool) =
        sqlx::query_as("SELECT role, disabled FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&st.db)
            .await?;
    let still_admin = role.unwrap_or(&cur_role) == "admin" && !disabled.unwrap_or(cur_dis);
    if n == 0 && !still_admin {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "there must be at least one enabled admin",
        ));
    }
    Ok(())
}

pub async fn update(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(r): Json<UpdateReq>,
) -> ApiResult<Json<Value>> {
    if let Some(role) = &r.role {
        check_role(role)?;
    }
    keep_an_admin(&st, id, r.role.as_deref(), r.disabled).await?;
    let hash = match &r.password {
        Some(p) => {
            crypto::check_password_strength(p).map_err(|e| ApiError::bad(e.to_string()))?;
            Some(crypto::hash_password(p)?)
        }
        None => None,
    };
    let res = sqlx::query(
        "UPDATE users SET role = COALESCE($2, role), disabled = COALESCE($3, disabled),
                password_hash = COALESCE($4, password_hash),
                password_changed_at = CASE WHEN $4 IS NULL THEN password_changed_at ELSE now() END,
                failed_logins = CASE WHEN $5 THEN 0 ELSE failed_logins END,
                locked_until = CASE WHEN $5 THEN NULL ELSE locked_until END
          WHERE id = $1",
    )
    .bind(id)
    .bind(&r.role)
    .bind(r.disabled)
    .bind(&hash)
    .bind(r.unlock.unwrap_or(false))
    .execute(&st.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    // Role, status or password changes end the user's sessions.
    if r.role.is_some() || r.disabled == Some(true) || hash.is_some() {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(id)
            .execute(&st.db)
            .await?;
    }
    audit(
        &st.db,
        &u.actor(),
        "user.update",
        Some(format!("user:{id}")),
        true,
        json!({"role": r.role, "disabled": r.disabled, "password_reset": hash.is_some(), "unlock": r.unlock}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

pub async fn remove(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if id == u.id {
        return Err(ApiError::new(StatusCode::CONFLICT, "you cannot delete yourself"));
    }
    keep_an_admin(&st, id, Some("readonly"), Some(true)).await?;
    let res = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&st.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    audit(
        &st.db,
        &u.actor(),
        "user.delete",
        Some(format!("user:{id}")),
        true,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

pub async fn reset_totp(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let res = sqlx::query("UPDATE users SET totp_enabled = FALSE, totp_sealed = NULL WHERE id = $1")
        .bind(id)
        .execute(&st.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    audit(
        &st.db,
        &u.actor(),
        "user.reset_totp",
        Some(format!("user:{id}")),
        true,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}
