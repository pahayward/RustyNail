//! HTTPS API. Every route is listed in [`ROUTES`] with the access it needs; the
//! access middleware refuses any route that is not listed (fail closed).

mod auth;
mod deploy;
mod nodes;
mod policies;
mod stats;
mod users;

use std::net::SocketAddr;

use axum::{
    Json, Router,
    extract::{ConnectInfo, MatchedPath, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post, put},
};
use serde_json::json;

pub use self::auth::ensure_setup_token;
use crate::{db::Actor, state::AppState};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// No session needed.
    Public,
    /// Any signed-in user, read-only included.
    User,
    /// Admins only.
    Admin,
}

use Access::*;

/// (method, path, access). Changing routes are Admin unless they only touch
/// the caller's own session or account, or change nothing (`/api/simulate`).
pub const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/api/health", Public),
    ("GET", "/api/setup", Public),
    ("POST", "/api/setup", Public),
    ("POST", "/api/auth/login", Public),
    ("POST", "/api/auth/logout", User),
    ("GET", "/api/auth/me", User),
    ("POST", "/api/me/password", User),
    ("POST", "/api/me/totp", User),
    ("POST", "/api/me/totp/enable", User),
    ("POST", "/api/me/totp/disable", User),
    // users
    ("GET", "/api/users", Admin),
    ("POST", "/api/users", Admin),
    ("PATCH", "/api/users/{id}", Admin),
    ("DELETE", "/api/users/{id}", Admin),
    ("POST", "/api/users/{id}/reset-totp", Admin),
    // nodes, groups, join tokens
    ("GET", "/api/nodes", User),
    ("GET", "/api/nodes/{id}", User),
    ("PATCH", "/api/nodes/{id}", Admin),
    ("DELETE", "/api/nodes/{id}", Admin),
    ("POST", "/api/nodes/{id}/revoke", Admin),
    ("GET", "/api/groups", User),
    ("POST", "/api/groups", Admin),
    ("PATCH", "/api/groups/{id}", Admin),
    ("DELETE", "/api/groups/{id}", Admin),
    ("GET", "/api/join-tokens", Admin),
    ("POST", "/api/join-tokens", Admin),
    ("DELETE", "/api/join-tokens/{id}", Admin),
    // policies
    ("GET", "/api/policies", User),
    ("POST", "/api/policies", Admin),
    ("GET", "/api/policies/{id}", User),
    ("PATCH", "/api/policies/{id}", Admin),
    ("DELETE", "/api/policies/{id}", Admin),
    ("PUT", "/api/policies/{id}/draft", Admin),
    ("GET", "/api/policies/{id}/diff", User),
    ("POST", "/api/policies/{id}/publish", Admin),
    ("GET", "/api/policies/{id}/versions", User),
    ("GET", "/api/versions/{id}", User),
    ("POST", "/api/versions/{id}/restore", Admin),
    ("POST", "/api/simulate", User),
    // deployments
    ("GET", "/api/deployments", User),
    ("POST", "/api/deployments", Admin),
    ("GET", "/api/deployments/{id}", User),
    // reporting
    ("GET", "/api/stats/summary", User),
    ("GET", "/api/stats/series", User),
    ("GET", "/api/stats/rules", User),
    ("GET", "/api/stats/top-blocked", User),
    ("GET", "/api/events", User),
    ("GET", "/api/alerts", User),
    // administration
    ("GET", "/api/audit", Admin),
    ("GET", "/api/settings", Admin),
    ("PUT", "/api/settings", Admin),
];

/// Non-GET routes a read-only user may call; everything else that changes
/// something is Admin (checked by a test).
#[cfg_attr(not(test), allow(dead_code))]
pub const READONLY_WRITE_ROUTES: &[&str] = &[
    "/api/setup",
    "/api/auth/login",
    "/api/auth/logout",
    "/api/me/password",
    "/api/me/totp",
    "/api/me/totp/enable",
    "/api/me/totp/disable",
    "/api/simulate",
];

pub fn access_for(method: &Method, path: &str) -> Option<Access> {
    ROUTES
        .iter()
        .find(|(m, p, _)| *m == method.as_str() && *p == path)
        .map(|(_, _, a)| *a)
}

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/api/health", get(|| async { Json(json!({"ok": true})) }))
        .route("/api/setup", get(auth::setup_status).post(auth::setup))
        .route("/api/auth/login", post(auth::login))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/auth/me", get(auth::me))
        .route("/api/me/password", post(auth::change_password))
        .route("/api/me/totp", post(auth::totp_begin))
        .route("/api/me/totp/enable", post(auth::totp_enable))
        .route("/api/me/totp/disable", post(auth::totp_disable))
        .route("/api/users", get(users::list).post(users::create))
        .route("/api/users/{id}", patch(users::update).delete(users::remove))
        .route("/api/users/{id}/reset-totp", post(users::reset_totp))
        .route("/api/nodes", get(nodes::list))
        .route(
            "/api/nodes/{id}",
            get(nodes::get_one).patch(nodes::update).delete(nodes::remove),
        )
        .route("/api/nodes/{id}/revoke", post(nodes::revoke))
        .route("/api/groups", get(nodes::groups).post(nodes::create_group))
        .route(
            "/api/groups/{id}",
            patch(nodes::rename_group).delete(nodes::delete_group),
        )
        .route("/api/join-tokens", get(nodes::tokens).post(nodes::create_token))
        .route("/api/join-tokens/{id}", delete(nodes::delete_token))
        .route("/api/policies", get(policies::list).post(policies::create))
        .route(
            "/api/policies/{id}",
            get(policies::get_one)
                .patch(policies::rename)
                .delete(policies::remove),
        )
        .route("/api/policies/{id}/draft", put(policies::save_draft))
        .route("/api/policies/{id}/diff", get(policies::diff))
        .route("/api/policies/{id}/publish", post(policies::publish))
        .route("/api/policies/{id}/versions", get(policies::versions))
        .route("/api/versions/{id}", get(policies::version))
        .route("/api/versions/{id}/restore", post(policies::restore))
        .route("/api/simulate", post(policies::simulate))
        .route("/api/deployments", get(deploy::list).post(deploy::create))
        .route("/api/deployments/{id}", get(deploy::get_one))
        .route("/api/stats/summary", get(stats::summary))
        .route("/api/stats/series", get(stats::series))
        .route("/api/stats/rules", get(stats::rules))
        .route("/api/stats/top-blocked", get(stats::top_blocked))
        .route("/api/events", get(stats::events))
        .route("/api/alerts", get(stats::alerts))
        .route("/api/audit", get(stats::audit))
        .route("/api/settings", get(stats::get_settings).put(stats::put_settings))
        .layer(middleware::from_fn_with_state(state.clone(), access))
        .fallback(fallback);
    api.layer(middleware::from_fn(security_headers)).with_state(state)
}

/// Unknown API paths get a JSON 404; everything else is the web UI.
async fn fallback(method: Method, uri: axum::http::Uri) -> Response {
    let path = uri.path();
    if path == "/api" || path.starts_with("/api/") {
        return ApiError::new(StatusCode::NOT_FOUND, "no such route").into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    }
    crate::ui::serve(path)
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(
        h,
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; \
         frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
    );
    set(h, "strict-transport-security", "max-age=31536000");
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    if !h.contains_key(header::CACHE_CONTROL) {
        set(h, "cache-control", "no-store");
    }
    res
}

/// The signed-in user, added to requests by the access middleware.
#[derive(Clone, Debug)]
pub struct AuthUser {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub token_hash: String,
    pub csrf: String,
    pub ip: String,
}

impl AuthUser {
    pub fn actor(&self) -> Actor {
        Actor {
            user_id: Some(self.id),
            username: Some(self.username.clone()),
            ip: Some(self.ip.clone()),
        }
    }
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

pub fn client_ip(req: &Request) -> String {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_default()
}

async fn access(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(path) = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
    else {
        return next.run(req).await; // unmatched: 404 from the fallback
    };
    let Some(acc) = access_for(req.method(), &path) else {
        log::error!("route {} {path} has no access rule; refusing", req.method());
        return ApiError::new(StatusCode::FORBIDDEN, "forbidden").into_response();
    };
    if acc == Public {
        return next.run(req).await;
    }
    let ip = client_ip(&req);
    let user = match auth::session_user(&st, req.headers(), &ip).await {
        Ok(Some(u)) => u,
        Ok(None) => return ApiError::new(StatusCode::UNAUTHORIZED, "sign in required").into_response(),
        Err(e) => return e.into_response(),
    };
    let safe = matches!(*req.method(), Method::GET | Method::HEAD);
    if !safe {
        let sent = req
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !crate::crypto::eq_ct(sent, &user.csrf) {
            return ApiError::new(StatusCode::FORBIDDEN, "missing or wrong CSRF token").into_response();
        }
    }
    if acc == Admin && !user.is_admin() {
        return ApiError::new(StatusCode::FORBIDDEN, "admin role required").into_response();
    }
    req.extensions_mut().insert(user);
    next.run(req).await
}

// ---------------------------------------------------------------- errors

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        ApiError {
            status,
            message: message.into(),
        }
    }
    pub fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not found")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"error": self.message}))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        if let Some(db) = e.downcast_ref::<sqlx::Error>() {
            return db_error(db);
        }
        log::error!("internal error: {e:#}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        db_error(&e)
    }
}

fn db_error(e: &sqlx::Error) -> ApiError {
    if let sqlx::Error::RowNotFound = e {
        return ApiError::not_found();
    }
    if let sqlx::Error::Database(d) = e {
        match d.code().as_deref() {
            Some("23505") => return ApiError::new(StatusCode::CONFLICT, "already exists"),
            Some("23503") => return ApiError::new(StatusCode::CONFLICT, "still in use"),
            _ => {}
        }
    }
    log::error!("database error: {e}");
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

pub type ApiResult<T> = Result<T, ApiError>;
