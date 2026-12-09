//! API tests against a real PostgreSQL (RUSTYNAIL_TEST_DATABASE_URL, a database
//! the test may create other databases from). Each run uses a new database.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::Body,
    extract::connect_info::MockConnectInfo,
    http::{HeaderMap, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::{
    api::{self, Access, READONLY_WRITE_ROUTES, ROUTES},
    ca::Ca,
    crypto, db,
    state::{App, Hub, RateLimiter},
};

struct Client {
    app: Router,
}

struct Resp {
    status: StatusCode,
    body: Value,
    headers: HeaderMap,
}

impl Resp {
    fn error(&self) -> &str {
        self.body["error"].as_str().unwrap_or("")
    }
}

#[derive(Clone, Default)]
struct Session {
    cookie: String,
    csrf: String,
}

impl Client {
    async fn call(&self, method: &str, path: &str, s: Option<&Session>, body: Option<Value>) -> Resp {
        let mut b = Request::builder().method(method).uri(path);
        if let Some(s) = s {
            b = b.header(header::COOKIE, &s.cookie);
            if !s.csrf.is_empty() {
                b = b.header("x-csrf-token", &s.csrf);
            }
        }
        let req = match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string()))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Resp {
            status,
            body,
            headers,
        }
    }

    // Test helper: the whole response is the useful error.
    #[allow(clippy::result_large_err)]
    async fn login(&self, user: &str, pw: &str, totp: Option<&str>) -> Result<Session, Resp> {
        let mut body = json!({"username": user, "password": pw});
        if let Some(t) = totp {
            body["totp"] = json!(t);
        }
        let r = self.call("POST", "/api/auth/login", None, Some(body)).await;
        if r.status != StatusCode::OK {
            return Err(r);
        }
        let set = r
            .headers
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set.contains("HttpOnly") && set.contains("Secure") && set.contains("SameSite=Strict"));
        Ok(Session {
            cookie: set.split(';').next().unwrap().to_string(),
            csrf: r.body["csrf_token"].as_str().unwrap().to_string(),
        })
    }
}

async fn fresh_db() -> Option<sqlx::PgPool> {
    let Ok(url) = std::env::var("RUSTYNAIL_TEST_DATABASE_URL") else {
        eprintln!("RUSTYNAIL_TEST_DATABASE_URL is not set: skipping database tests");
        return None;
    };
    let admin = sqlx::PgPool::connect(&url).await.expect("test database");
    let name = format!("rn_test_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let base = url.rsplit_once('/').unwrap().0;
    Some(db::connect(&format!("{base}/{name}")).await.unwrap())
}

async fn setup() -> Option<(Client, Arc<App>)> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pool = fresh_db().await?;
    let sealer = db::sealer(&pool, "test deployment secret").await.unwrap();
    let ca = Ca::load_or_create(&pool, &sealer).await.unwrap();
    let st = Arc::new(App {
        db: pool,
        sealer,
        ca,
        hub: Hub::default(),
        login_limiter: RateLimiter::new(1000, Duration::from_secs(60)),
    });
    let app = api::router(st.clone()).layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    Some((Client { app }, st))
}

const ADMIN_PW: &str = "admin password 123";
const RO_PW: &str = "readonly password 123";

/// Fills path parameters with values of the right type.
fn concrete(path: &str) -> String {
    if path.starts_with("/api/nodes/") {
        path.replace("{id}", "00000000-0000-0000-0000-000000000001")
    } else {
        path.replace("{id}", "1")
    }
}

#[tokio::test]
async fn access_control_and_flows() {
    let Some((c, st)) = setup().await else { return };

    // --- first admin through the one-time setup token
    assert_eq!(c.call("GET", "/api/setup", None, None).await.body["needed"], true);
    let token = api::ensure_setup_token(&st.db).await.unwrap().unwrap();
    let bad = c
        .call(
            "POST",
            "/api/setup",
            None,
            Some(json!({"token": "nope", "username": "admin", "password": ADMIN_PW})),
        )
        .await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
    let r = c
        .call(
            "POST",
            "/api/setup",
            None,
            Some(json!({"token": token, "username": "admin", "password": ADMIN_PW})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let again = c
        .call(
            "POST",
            "/api/setup",
            None,
            Some(json!({"token": token, "username": "admin2", "password": ADMIN_PW})),
        )
        .await;
    assert_eq!(again.status, StatusCode::FORBIDDEN, "setup token is one-time");
    assert!(api::ensure_setup_token(&st.db).await.unwrap().is_none());

    let admin = c
        .login("admin", ADMIN_PW, None)
        .await
        .map_err(|r| r.body)
        .unwrap();
    let r = c
        .call(
            "POST",
            "/api/users",
            Some(&admin),
            Some(json!({"username": "viewer", "password": RO_PW, "role": "readonly"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let short = c
        .call(
            "POST",
            "/api/users",
            Some(&admin),
            Some(json!({"username": "x", "password": "short", "role": "readonly"})),
        )
        .await;
    assert_eq!(short.status, StatusCode::BAD_REQUEST);
    let ro = c.login("viewer", RO_PW, None).await.map_err(|r| r.body).unwrap();

    // --- the access table itself
    for (m, p, a) in ROUTES {
        let changes = *m != "GET";
        if changes && !READONLY_WRITE_ROUTES.contains(p) {
            assert_eq!(
                *a,
                Access::Admin,
                "{m} {p} changes something but is not Admin-only"
            );
        }
    }
    for p in READONLY_WRITE_ROUTES {
        assert!(ROUTES.iter().any(|(_, q, _)| q == p), "{p} is not a route");
    }

    // --- walk every route
    for (m, p, a) in ROUTES {
        let path = concrete(p);
        let body = (*m != "GET").then(|| json!({}));
        // Signed out: everything but public routes needs a session.
        if *a != Access::Public {
            let r = c.call(m, &path, None, body.clone()).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{m} {p} without a session");
        }
        if *p == "/api/auth/logout" {
            continue; // would end the sessions the walk uses; tested at the end
        }
        // Read-only user: 403 on every admin route (the requirement for M2).
        let r = c.call(m, &path, Some(&ro), body.clone()).await;
        if *a == Access::Admin {
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{m} {p} as read-only");
            assert_eq!(r.error(), "admin role required", "{m} {p}");
        } else {
            assert_ne!(r.error(), "admin role required", "{m} {p} as read-only");
            assert_ne!(r.status, StatusCode::UNAUTHORIZED, "{m} {p} as read-only");
        }
        // Changing routes refuse a missing CSRF token, even for admins.
        if *m != "GET" && *a != Access::Public {
            let no_csrf = Session {
                cookie: admin.cookie.clone(),
                csrf: String::new(),
            };
            let r = c.call(m, &path, Some(&no_csrf), body.clone()).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{m} {p} without CSRF");
        }
        // Every listed route is really routed (not the fallback, not 405).
        let r = c.call(m, &path, Some(&admin), body.clone()).await;
        assert_ne!(r.error(), "no such route", "{m} {p} is listed but not routed");
        assert_ne!(r.status, StatusCode::METHOD_NOT_ALLOWED, "{m} {p}");
    }
    // Unlisted route: 404 from the fallback.
    assert_eq!(
        c.call("GET", "/api/nope", Some(&admin), None).await.status,
        StatusCode::NOT_FOUND
    );
    // Security headers.
    let r = c.call("GET", "/api/health", None, None).await;
    assert!(r.headers.get("content-security-policy").is_some());
    assert_eq!(r.headers.get("x-frame-options").unwrap(), "DENY");

    // --- policy: draft, diff, publish, simulate
    let r = c
        .call(
            "POST",
            "/api/policies",
            Some(&admin),
            Some(json!({"name": "edge", "toml": "[[zone]]\nname = \"lan\"\nsubnets = [\"10.0.0.0/8\"]\n\n[[rule]]\nid = 10\nname = \"web\"\naction = \"allow\"\nin_zone = [\"lan\"]\nproto = \"tcp\"\ndport = [\"443\"]\n"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let pid = r.body["id"].as_i64().unwrap();
    let d = c
        .call("GET", &format!("/api/policies/{pid}/diff"), Some(&ro), None)
        .await;
    assert!(
        d.body["diff"].as_str().unwrap().contains("+name = \"web\""),
        "{:?}",
        d.body
    );
    let r = c
        .call(
            "POST",
            &format!("/api/policies/{pid}/publish"),
            Some(&admin),
            Some(json!({"comment": "first"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let vid = r.body["version_id"].as_i64().unwrap();
    let dup = c
        .call(
            "POST",
            &format!("/api/policies/{pid}/publish"),
            Some(&admin),
            Some(json!({})),
        )
        .await;
    assert_eq!(
        dup.status,
        StatusCode::CONFLICT,
        "unchanged draft is not published twice"
    );
    let bad = c
        .call(
            "PUT",
            &format!("/api/policies/{pid}/draft"),
            Some(&admin),
            Some(json!({"toml": "[[rule]]\nname = \"x\"\naction = \"allow\"\nin_zone = [\"nowhere\"]\n"})),
        )
        .await;
    assert_eq!(bad.body["valid"], false);
    let r = c
        .call(
            "POST",
            &format!("/api/policies/{pid}/publish"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid draft is not published"
    );
    let sim = |dport: u16| json!({"version_id": vid, "src": "10.1.1.1", "dst": "8.8.8.8", "proto": "tcp", "dport": dport, "in_zone": "lan"});
    let r = c.call("POST", "/api/simulate", Some(&ro), Some(sim(443))).await;
    assert_eq!(r.body["action"], "allow", "{:?}", r.body);
    assert_eq!(r.body["rule_id"], 10);
    let r = c.call("POST", "/api/simulate", Some(&ro), Some(sim(80))).await;
    assert_eq!(r.body["action"], "deny");
    assert_eq!(r.body["default"], true);

    // --- reporting queries with every filter (catches SQL typing errors)
    for q in [
        "/api/events?addr=10.0.0.0/8&src=10.1.1.1&dst=8.8.8.0/24&port=25&rule=1&kind=drop&reason=x&limit=5",
        "/api/events?node=00000000-0000-0000-0000-000000000001&before_id=9",
        "/api/stats/series?range=7d&names=blocked,rx_packets",
        "/api/stats/summary?range=30d",
        "/api/stats/rules?range=1h",
        "/api/stats/top-blocked?range=24h&limit=3",
        "/api/alerts",
    ] {
        let r = c.call("GET", q, Some(&ro), None).await;
        assert_eq!(r.status, StatusCode::OK, "{q}: {:?}", r.body);
    }
    let r = c
        .call("GET", "/api/events?addr=not-an-address", Some(&ro), None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // --- join token: shown once, carries the CA fingerprint
    let r = c
        .call(
            "POST",
            "/api/join-tokens",
            Some(&admin),
            Some(json!({"description": "t"})),
        )
        .await;
    let t = r.body["token"].as_str().unwrap();
    assert!(t.ends_with(&st.ca.fingerprint));
    let list = c.call("GET", "/api/join-tokens", Some(&admin), None).await;
    assert!(!list.body.to_string().contains(t.split('.').nth(1).unwrap()));

    // --- audit log: written, readable by admins, append-only
    let r = c.call("GET", "/api/audit?limit=500", Some(&admin), None).await;
    let actions: Vec<&str> = r.body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for a in [
        "setup.first_admin",
        "login",
        "user.create",
        "policy.create",
        "policy.publish",
        "join_token.create",
    ] {
        assert!(actions.contains(&a), "audit log lacks {a}: {actions:?}");
    }
    assert!(
        sqlx::query("UPDATE audit_log SET action = 'x'")
            .execute(&st.db)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM audit_log")
            .execute(&st.db)
            .await
            .is_err()
    );

    // --- TOTP: enrol, then sign-in needs the code, codes are single-use
    let r = c.call("POST", "/api/me/totp", Some(&ro), Some(json!({}))).await;
    let secret = data_encoding::BASE32_NOPAD
        .decode(r.body["secret"].as_str().unwrap().as_bytes())
        .unwrap();
    let now = chrono::Utc::now().timestamp() as u64;
    let code = format!("{:06}", crypto::totp_code(&secret, now / 30));
    let r = c
        .call(
            "POST",
            "/api/me/totp/enable",
            Some(&ro),
            Some(json!({"code": code})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = c.login("viewer", RO_PW, None).await.err().unwrap();
    assert_eq!(r.body["totp_required"], true);
    assert!(
        c.login("viewer", RO_PW, Some(&code)).await.is_err(),
        "replayed code refused"
    );
    let next = format!("{:06}", crypto::totp_code(&secret, now / 30 + 1));
    assert!(c.login("viewer", RO_PW, Some(&next)).await.is_ok());

    // --- lockout after repeated failures
    for _ in 0..5 {
        assert_eq!(
            c.login("admin", "wrong", None).await.err().unwrap().status,
            StatusCode::UNAUTHORIZED
        );
    }
    let r = c.login("admin", ADMIN_PW, None).await.err().unwrap();
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "locked after 5 failures");

    // --- logout ends the session
    let r = c
        .call("POST", "/api/auth/logout", Some(&ro), Some(json!({})))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        c.call("GET", "/api/auth/me", Some(&ro), None).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn partitions_and_rollups() {
    let Some((_, st)) = setup().await else { return };
    crate::maint::run_once(&st.db).await.unwrap();
    let node = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO metrics_1m (node_id, ts, name, value) VALUES ($1, date_trunc('minute', now()), 'rx_packets', 5)")
        .bind(node)
        .execute(&st.db)
        .await
        .unwrap();
    crate::maint::run_once(&st.db).await.unwrap();
    let v: i64 =
        sqlx::query_scalar("SELECT value FROM metrics_1h WHERE node_id = $1 AND name = 'rx_packets'")
            .bind(node)
            .fetch_one(&st.db)
            .await
            .unwrap();
    assert_eq!(v, 5);
}
