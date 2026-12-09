//! First-admin setup, sign-in, sessions, own password and TOTP.

use axum::{
    Extension, Json,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::net::SocketAddr;

use super::{ApiError, ApiResult, AuthUser};
use crate::{
    crypto::{self, sha256_hex},
    db::{Actor, audit},
    state::AppState,
};

/// `__Host-` cookies must be Secure, Path=/ and have no Domain.
pub const SESSION_COOKIE: &str = "__Host-rn_session";
const IDLE_SECS: i64 = 2 * 3600;
const ABSOLUTE_SECS: i64 = 24 * 3600;
const MAX_FAILED: i32 = 5;
const LOCK_MINUTES: i64 = 15;

fn now_unix() -> u64 {
    Utc::now().timestamp().max(0) as u64
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

/// Loads the session from the cookie and refreshes its idle timer.
pub async fn session_user(st: &AppState, headers: &HeaderMap, ip: &str) -> ApiResult<Option<AuthUser>> {
    let Some(token) = cookie_value(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    let th = sha256_hex(token.as_bytes());
    let row: Option<(i64, String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT u.id, u.username, u.role, s.csrf_token, s.last_seen
           FROM sessions s JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = $1 AND s.expires_at > now() AND NOT u.disabled
            AND s.last_seen > now() - make_interval(secs => $2)",
    )
    .bind(&th)
    .bind(IDLE_SECS as f64)
    .fetch_optional(&st.db)
    .await?;
    let Some((id, username, role, csrf, last_seen)) = row else {
        return Ok(None);
    };
    if (Utc::now() - last_seen).num_seconds() > 30 {
        sqlx::query("UPDATE sessions SET last_seen = now() WHERE token_hash = $1")
            .bind(&th)
            .execute(&st.db)
            .await?;
    }
    Ok(Some(AuthUser {
        id,
        username,
        role,
        token_hash: th,
        csrf,
        ip: ip.to_string(),
    }))
}

fn session_cookie(token: &str, max_age: i64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    ))
    .unwrap()
}

pub async fn create_session(
    db: &PgPool,
    user_id: i64,
    ip: &str,
    ua: &str,
) -> anyhow::Result<(String, String)> {
    let token = crypto::random_token();
    let csrf = crypto::random_token();
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, ip, user_agent)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4), $5, $6)",
    )
    .bind(sha256_hex(token.as_bytes()))
    .bind(user_id)
    .bind(&csrf)
    .bind(ABSOLUTE_SECS as f64)
    .bind(ip)
    .bind(ua.chars().take(200).collect::<String>())
    .execute(db)
    .await?;
    Ok((token, csrf))
}

fn user_json(id: i64, username: &str, role: &str, totp: bool) -> Value {
    json!({"id": id, "username": username, "role": role, "totp_enabled": totp})
}

// ---------------------------------------------------------------- setup

/// When no user exists, makes sure a setup token exists and returns it (new
/// tokens only; an existing one cannot be read back).
pub async fn ensure_setup_token(db: &PgPool) -> anyhow::Result<Option<String>> {
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(db)
        .await?;
    if users > 0 {
        sqlx::query("DELETE FROM setup_token").execute(db).await?;
        return Ok(None);
    }
    let token = crypto::random_token();
    sqlx::query(
        "INSERT INTO setup_token (id, token_hash) VALUES (1, $1)
         ON CONFLICT (id) DO UPDATE SET token_hash = EXCLUDED.token_hash, created_at = now()",
    )
    .bind(sha256_hex(token.as_bytes()))
    .execute(db)
    .await?;
    Ok(Some(token))
}

pub async fn setup_status(State(st): State<AppState>) -> ApiResult<Json<Value>> {
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&st.db)
        .await?;
    Ok(Json(json!({"needed": users == 0})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupReq {
    token: String,
    username: String,
    password: String,
}

pub async fn setup(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(r): Json<SetupReq>,
) -> ApiResult<Json<Value>> {
    let ip = addr.ip().to_string();
    if !st.login_limiter.check(addr.ip()) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts; wait and retry",
        ));
    }
    super::users::check_username(&r.username)?;
    crypto::check_password_strength(&r.password).map_err(|e| ApiError::bad(e.to_string()))?;
    let hash = crypto::hash_password(&r.password)?;
    let mut tx = st.db.begin().await?;
    // Lock the token row so two requests cannot both create an admin.
    let stored: Option<String> =
        sqlx::query_scalar("SELECT token_hash FROM setup_token WHERE id = 1 FOR UPDATE")
            .fetch_optional(&mut *tx)
            .await?;
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&mut *tx)
        .await?;
    let valid =
        users == 0 && stored.is_some_and(|h| crypto::eq_ct(&h, &sha256_hex(r.token.trim().as_bytes())));
    if !valid {
        drop(tx);
        audit(
            &st.db,
            &Actor {
                ip: Some(ip),
                username: Some(r.username),
                ..Default::default()
            },
            "setup",
            None,
            false,
            json!({}),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid or used setup token",
        ));
    }
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, 'admin') RETURNING id",
    )
    .bind(&r.username)
    .bind(&hash)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM setup_token").execute(&mut *tx).await?;
    tx.commit().await?;
    let actor = Actor {
        user_id: Some(id),
        username: Some(r.username.clone()),
        ip: Some(ip),
    };
    audit(
        &st.db,
        &actor,
        "setup.first_admin",
        Some(format!("user:{id}")),
        true,
        json!({}),
    )
    .await;
    Ok(Json(
        json!({"created": user_json(id, &r.username, "admin", false)}),
    ))
}

// ---------------------------------------------------------------- sign-in

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginReq {
    username: String,
    password: String,
    #[serde(default)]
    totp: Option<String>,
}

type LoginRow = (
    i64,
    String,
    String,
    bool,
    Option<Vec<u8>>,
    bool,
    i64,
    i32,
    Option<DateTime<Utc>>,
);

pub async fn login(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(r): Json<LoginReq>,
) -> ApiResult<Response> {
    let ip = addr.ip().to_string();
    let actor = Actor {
        user_id: None,
        username: Some(r.username.clone()),
        ip: Some(ip.clone()),
    };
    if !st.login_limiter.check(addr.ip()) {
        audit(
            &st.db,
            &actor,
            "login",
            None,
            false,
            json!({"reason": "rate limited"}),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts; wait and retry",
        ));
    }
    let row: Option<LoginRow> = sqlx::query_as(
        "SELECT id, password_hash, role, disabled, totp_sealed, totp_enabled, totp_last_step, failed_logins, locked_until
           FROM users WHERE username = $1",
    )
    .bind(&r.username)
    .fetch_optional(&st.db)
    .await?;
    let fail = |reason: &'static str| ApiError::new(StatusCode::UNAUTHORIZED, reason);
    let Some((id, phash, role, disabled, totp_sealed, totp_enabled, last_step, _failed, locked)) = row else {
        crypto::verify_password(&r.password, crypto::dummy_hash());
        audit(
            &st.db,
            &actor,
            "login",
            None,
            false,
            json!({"reason": "unknown user"}),
        )
        .await;
        return Err(fail("wrong username or password"));
    };
    let actor = Actor {
        user_id: Some(id),
        ..actor
    };
    if locked.is_some_and(|t| t > Utc::now()) {
        audit(&st.db, &actor, "login", None, false, json!({"reason": "locked"})).await;
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "account temporarily locked after failed sign-ins",
        ));
    }
    let pw_ok = crypto::verify_password(&r.password, &phash);
    let mut totp_step = None;
    let totp_ok = if !pw_ok || !totp_enabled {
        true
    } else {
        match (&r.totp, &totp_sealed) {
            (Some(code), Some(sealed)) => {
                let secret = st.sealer.open(sealed)?;
                totp_step = crypto::totp_verify(&secret, code, now_unix(), last_step as u64);
                totp_step.is_some()
            }
            _ => {
                // Password right, code missing: ask for it without counting a failure.
                return Ok((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "two-factor code required", "totp_required": true})),
                )
                    .into_response());
            }
        }
    };
    if !pw_ok || !totp_ok || disabled {
        let reason = if disabled {
            "disabled"
        } else if !pw_ok {
            "wrong password"
        } else {
            "wrong two-factor code"
        };
        sqlx::query(
            "UPDATE users SET failed_logins = failed_logins + 1,
                    locked_until = CASE WHEN failed_logins + 1 >= $2 THEN now() + make_interval(mins => $3) ELSE locked_until END
              WHERE id = $1",
        )
        .bind(id)
        .bind(MAX_FAILED)
        .bind(LOCK_MINUTES as i32)
        .execute(&st.db)
        .await?;
        audit(&st.db, &actor, "login", None, false, json!({"reason": reason})).await;
        return Err(fail("wrong username or password"));
    }
    sqlx::query(
        "UPDATE users SET failed_logins = 0, locked_until = NULL,
                totp_last_step = GREATEST(totp_last_step, $2) WHERE id = $1",
    )
    .bind(id)
    .bind(totp_step.unwrap_or(0) as i64)
    .execute(&st.db)
    .await?;
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (token, csrf) = create_session(&st.db, id, &ip, ua).await?;
    audit(&st.db, &actor, "login", None, true, json!({})).await;
    let mut res = Json(json!({"user": user_json(id, &r.username, &role, totp_enabled), "csrf_token": csrf}))
        .into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&token, ABSOLUTE_SECS));
    Ok(res)
}

pub async fn logout(State(st): State<AppState>, Extension(u): Extension<AuthUser>) -> ApiResult<Response> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(&u.token_hash)
        .execute(&st.db)
        .await?;
    audit(&st.db, &u.actor(), "logout", None, true, json!({})).await;
    let mut res = Json(json!({"ok": true})).into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, session_cookie("", 0));
    Ok(res)
}

pub async fn me(State(st): State<AppState>, Extension(u): Extension<AuthUser>) -> ApiResult<Json<Value>> {
    let totp: bool = sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
        .bind(u.id)
        .fetch_one(&st.db)
        .await?;
    Ok(Json(
        json!({"user": user_json(u.id, &u.username, &u.role, totp), "csrf_token": u.csrf}),
    ))
}

// ---------------------------------------------------------------- own account

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordReq {
    current: String,
    new: String,
}

pub async fn change_password(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Json(r): Json<PasswordReq>,
) -> ApiResult<Json<Value>> {
    let phash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(u.id)
        .fetch_one(&st.db)
        .await?;
    if !crypto::verify_password(&r.current, &phash) {
        audit(
            &st.db,
            &u.actor(),
            "user.password",
            Some(format!("user:{}", u.id)),
            false,
            json!({}),
        )
        .await;
        return Err(ApiError::new(StatusCode::FORBIDDEN, "current password is wrong"));
    }
    crypto::check_password_strength(&r.new).map_err(|e| ApiError::bad(e.to_string()))?;
    let h = crypto::hash_password(&r.new)?;
    sqlx::query("UPDATE users SET password_hash = $2, password_changed_at = now() WHERE id = $1")
        .bind(u.id)
        .bind(h)
        .execute(&st.db)
        .await?;
    // Other sessions of this user end.
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(u.id)
        .bind(&u.token_hash)
        .execute(&st.db)
        .await?;
    audit(
        &st.db,
        &u.actor(),
        "user.password",
        Some(format!("user:{}", u.id)),
        true,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

/// Starts TOTP enrolment: stores a new (not yet enabled) secret and returns it.
pub async fn totp_begin(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
) -> ApiResult<Json<Value>> {
    let enabled: bool = sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = $1")
        .bind(u.id)
        .fetch_one(&st.db)
        .await?;
    if enabled {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "two-factor is already enabled",
        ));
    }
    let secret = crypto::new_totp_secret();
    sqlx::query("UPDATE users SET totp_sealed = $2 WHERE id = $1")
        .bind(u.id)
        .bind(st.sealer.seal(&secret))
        .execute(&st.db)
        .await?;
    Ok(Json(json!({
        "secret": crypto::totp_secret_b32(&secret),
        "otpauth_uri": crypto::totp_uri(&secret, &u.username),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpReq {
    code: String,
    #[serde(default)]
    password: Option<String>,
}

pub async fn totp_enable(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Json(r): Json<TotpReq>,
) -> ApiResult<Json<Value>> {
    let (sealed, last): (Option<Vec<u8>>, i64) =
        sqlx::query_as("SELECT totp_sealed, totp_last_step FROM users WHERE id = $1")
            .bind(u.id)
            .fetch_one(&st.db)
            .await?;
    let Some(sealed) = sealed else {
        return Err(ApiError::bad("start two-factor setup first"));
    };
    let secret = st.sealer.open(&sealed)?;
    let Some(step) = crypto::totp_verify(&secret, &r.code, now_unix(), last as u64) else {
        return Err(ApiError::bad("wrong code"));
    };
    sqlx::query("UPDATE users SET totp_enabled = TRUE, totp_last_step = $2 WHERE id = $1")
        .bind(u.id)
        .bind(step as i64)
        .execute(&st.db)
        .await?;
    audit(
        &st.db,
        &u.actor(),
        "user.totp_enable",
        Some(format!("user:{}", u.id)),
        true,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

pub async fn totp_disable(
    State(st): State<AppState>,
    Extension(u): Extension<AuthUser>,
    Json(r): Json<TotpReq>,
) -> ApiResult<Json<Value>> {
    let (phash, sealed, enabled, last): (String, Option<Vec<u8>>, bool, i64) = sqlx::query_as(
        "SELECT password_hash, totp_sealed, totp_enabled, totp_last_step FROM users WHERE id = $1",
    )
    .bind(u.id)
    .fetch_one(&st.db)
    .await?;
    let (Some(sealed), true) = (sealed, enabled) else {
        return Err(ApiError::bad("two-factor is not enabled"));
    };
    let pw_ok = r
        .password
        .as_deref()
        .is_some_and(|p| crypto::verify_password(p, &phash));
    let secret = st.sealer.open(&sealed)?;
    let code_ok = crypto::totp_verify(&secret, &r.code, now_unix(), last as u64).is_some();
    if !pw_ok || !code_ok {
        audit(
            &st.db,
            &u.actor(),
            "user.totp_disable",
            Some(format!("user:{}", u.id)),
            false,
            json!({}),
        )
        .await;
        return Err(ApiError::new(StatusCode::FORBIDDEN, "password or code is wrong"));
    }
    sqlx::query("UPDATE users SET totp_enabled = FALSE, totp_sealed = NULL WHERE id = $1")
        .bind(u.id)
        .execute(&st.db)
        .await?;
    audit(
        &st.db,
        &u.actor(),
        "user.totp_disable",
        Some(format!("user:{}", u.id)),
        true,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}
