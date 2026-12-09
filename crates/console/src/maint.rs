//! Housekeeping: daily partitions, hourly rollups, retention, expired sessions.

use anyhow::Result;
use chrono::{Duration, NaiveDate, Utc};
use sqlx::PgPool;

use crate::db;

const PARTITIONED: &[&str] = &["metrics_1m", "events"];

/// Creates daily partitions from yesterday to three days ahead.
pub async fn ensure_partitions(db: &PgPool) -> Result<()> {
    let today = Utc::now().date_naive();
    for table in PARTITIONED {
        for off in -1..=3 {
            let d = today + Duration::days(off);
            let next = d + Duration::days(1);
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE TABLE IF NOT EXISTS {table}_p{} PARTITION OF {table}
                 FOR VALUES FROM ('{} 00:00:00+00') TO ('{} 00:00:00+00')",
                d.format("%Y%m%d"),
                d.format("%Y-%m-%d"),
                next.format("%Y-%m-%d"),
            )))
            .execute(db)
            .await?;
        }
    }
    Ok(())
}

/// Drops whole daily partitions older than the retention setting.
async fn drop_old_partitions(db: &PgPool, s: &db::Settings) -> Result<()> {
    for table in PARTITIONED {
        let keep = if *table == "events" {
            s.retention_events_days
        } else {
            s.retention_metrics_1m_days
        };
        let cutoff = Utc::now().date_naive() - Duration::days(keep as i64);
        let parts: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_inherits i
               JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
              WHERE p.relname = $1",
        )
        .bind(table)
        .fetch_all(db)
        .await?;
        for part in parts {
            let Some(day) = part
                .strip_prefix(&format!("{table}_p"))
                .and_then(|d| NaiveDate::parse_from_str(d, "%Y%m%d").ok())
            else {
                continue;
            };
            // A partition covers [day, day+1); drop it once all of it is past the cutoff.
            if day + Duration::days(1) <= cutoff {
                sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE IF EXISTS {part}")))
                    .execute(db)
                    .await?;
                log::info!("dropped partition {part} (retention {keep} days)");
            }
        }
    }
    Ok(())
}

/// Recomputes the last three hours of hourly rollups from minute data.
async fn rollup(db: &PgPool) -> Result<()> {
    sqlx::query(
        "INSERT INTO metrics_1h (node_id, ts, name, value)
         SELECT node_id, date_trunc('hour', ts), name, sum(value)::bigint FROM metrics_1m
          WHERE ts >= date_trunc('hour', now()) - interval '2 hours'
          GROUP BY 1, 2, 3
         ON CONFLICT (node_id, ts, name) DO UPDATE SET value = EXCLUDED.value",
    )
    .execute(db)
    .await?;
    Ok(())
}

async fn expire(db: &PgPool, s: &db::Settings) -> Result<()> {
    sqlx::query("DELETE FROM metrics_1h WHERE ts < now() - make_interval(days => $1)")
        .bind(s.retention_metrics_1h_days as i32)
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < now() OR last_seen < now() - interval '1 day'")
        .execute(db)
        .await?;
    Ok(())
}

pub async fn run_once(db: &PgPool) -> Result<()> {
    let s = db::settings(db).await?;
    ensure_partitions(db).await?;
    rollup(db).await?;
    drop_old_partitions(db, &s).await?;
    expire(db, &s).await?;
    Ok(())
}

pub async fn run(db: PgPool) {
    loop {
        if let Err(e) = run_once(&db).await {
            log::error!("maintenance: {e:#}");
        }
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}
