//! Database connection, migrations, settings, deployment secret check, audit log.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, postgres::PgPoolOptions};

use crate::crypto::{Sealer, random_bytes};

pub async fn connect(url: &str) -> Result<PgPool> {
    let mut last = None;
    // The database may still be starting (compose brings both up together).
    for _ in 0..60 {
        match PgPoolOptions::new().max_connections(16).connect(url).await {
            Ok(p) => {
                sqlx::migrate!("./migrations")
                    .run(&p)
                    .await
                    .context("running migrations")?;
                return Ok(p);
            }
            Err(e) => {
                last = Some(e);
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
    Err(last.unwrap()).context("connecting to PostgreSQL")
}

const CHECK_PLAIN: &[u8] = b"rustynail deployment secret check";

/// Derives the sealing key; on first start stores the salt, later checks the
/// secret is the same one.
pub async fn sealer(db: &PgPool, secret: &str) -> Result<Sealer> {
    if secret.len() < 16 {
        bail!("the deployment secret must be at least 16 characters");
    }
    if let Some((salt, check)) =
        sqlx::query_as::<_, (Vec<u8>, Vec<u8>)>("SELECT salt, check_sealed FROM secret_salt WHERE id = 1")
            .fetch_optional(db)
            .await?
    {
        let s = Sealer::derive(secret, &salt)?;
        match s.open(&check) {
            Ok(p) if p == CHECK_PLAIN => return Ok(s),
            _ => bail!("the deployment secret does not match the one this database was created with"),
        }
    }
    let salt = random_bytes::<16>().to_vec();
    let s = Sealer::derive(secret, &salt)?;
    sqlx::query("INSERT INTO secret_salt (id, salt, check_sealed) VALUES (1, $1, $2) ON CONFLICT DO NOTHING")
        .bind(&salt)
        .bind(s.seal(CHECK_PLAIN))
        .execute(db)
        .await?;
    // Re-read in case another instance raced us.
    Box::pin(sealer(db, secret)).await
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub retention_metrics_1m_days: u32,
    pub retention_metrics_1h_days: u32,
    pub retention_events_days: u32,
    pub default_confirm_timeout_secs: u32,
    /// Flow table use (percent) that raises an alert.
    pub flow_alert_percent: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            retention_metrics_1m_days: 7,
            retention_metrics_1h_days: 90,
            retention_events_days: 14,
            default_confirm_timeout_secs: 60,
            flow_alert_percent: 80,
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        let ok = |v: u32, lo: u32, hi: u32, n: &str| -> Result<()> {
            if v < lo || v > hi {
                bail!("{n} must be between {lo} and {hi}");
            }
            Ok(())
        };
        ok(self.retention_metrics_1m_days, 1, 60, "retention_metrics_1m_days")?;
        ok(
            self.retention_metrics_1h_days,
            1,
            3650,
            "retention_metrics_1h_days",
        )?;
        ok(self.retention_events_days, 1, 365, "retention_events_days")?;
        ok(
            self.default_confirm_timeout_secs,
            10,
            3600,
            "default_confirm_timeout_secs",
        )?;
        ok(self.flow_alert_percent, 1, 100, "flow_alert_percent")?;
        Ok(())
    }
}

pub async fn settings(db: &PgPool) -> Result<Settings> {
    let v: Option<serde_json::Value> = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'console'")
        .fetch_optional(db)
        .await?;
    Ok(match v {
        Some(v) => serde_json::from_value(v).unwrap_or_default(),
        None => Settings::default(),
    })
}

pub async fn save_settings(db: &PgPool, s: &Settings) -> Result<()> {
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ('console', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(serde_json::to_value(s)?)
    .execute(db)
    .await?;
    Ok(())
}

/// Who did something, for the audit log.
#[derive(Clone, Debug, Default)]
pub struct Actor {
    pub user_id: Option<i64>,
    pub username: Option<String>,
    pub ip: Option<String>,
}

pub async fn audit(
    db: &PgPool,
    actor: &Actor,
    action: &str,
    target: Option<String>,
    success: bool,
    detail: serde_json::Value,
) {
    let r = sqlx::query(
        "INSERT INTO audit_log (user_id, username, ip, action, target, success, detail) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(actor.user_id)
    .bind(&actor.username)
    .bind(&actor.ip)
    .bind(action)
    .bind(target)
    .bind(success)
    .bind(detail)
    .execute(db)
    .await;
    if let Err(e) = r {
        log::error!("writing audit log ({action}): {e}");
    }
}
