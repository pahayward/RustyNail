//! rustynail-console: management API (HTTPS) and node service (gRPC, mutual TLS).

mod api;
mod ca;
mod crypto;
mod db;
mod grpc;
mod maint;
mod state;
mod sync;
mod ui;

#[cfg(test)]
mod tests;

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use axum_server::tls_rustls::RustlsConfig;
use clap::{Parser, Subcommand};

use crate::state::{App, AppState, Hub, RateLimiter};

#[derive(Parser)]
#[command(name = "rustynail-console", version, about = "RustyNail management console")]
struct Cli {
    /// PostgreSQL connection URL.
    #[arg(long, env = "RUSTYNAIL_DATABASE_URL", hide_env_values = true)]
    database_url: String,
    /// Deployment secret (at least 16 characters); seals the CA key and TOTP secrets.
    #[arg(long, env = "RUSTYNAIL_SECRET", hide_env_values = true)]
    secret: Option<String>,
    /// File holding the deployment secret (alternative to --secret).
    #[arg(long, env = "RUSTYNAIL_SECRET_FILE")]
    secret_file: Option<PathBuf>,
    #[command(flatten)]
    serve: ServeArgs,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve the API and the node service (default).
    Serve,
    /// Print a new one-time setup token (only while no user exists).
    SetupToken,
}

#[derive(clap::Args, Clone)]
struct ServeArgs {
    #[arg(long, env = "RUSTYNAIL_HTTPS_ADDR", default_value = "0.0.0.0:8443")]
    https_addr: SocketAddr,
    #[arg(long, env = "RUSTYNAIL_GRPC_ADDR", default_value = "0.0.0.0:8444")]
    grpc_addr: SocketAddr,
    /// Keeps the self-signed HTTPS certificate and the setup token file.
    #[arg(
        long,
        env = "RUSTYNAIL_DATA_DIR",
        default_value = "/var/lib/rustynail-console"
    )]
    data_dir: PathBuf,
    /// Your HTTPS certificate chain (PEM); without it a self-signed one is made.
    #[arg(long, env = "RUSTYNAIL_TLS_CERT", requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    #[arg(long, env = "RUSTYNAIL_TLS_KEY", requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Names for the self-signed HTTPS certificate (comma-separated).
    #[arg(
        long,
        env = "RUSTYNAIL_HTTPS_NAMES",
        default_value = "localhost",
        value_delimiter = ','
    )]
    https_names: Vec<String>,
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    if let Err(e) = rt.block_on(real_main(cli)) {
        log::error!("{e:#}");
        std::process::exit(1);
    }
}

fn secret(cli: &Cli) -> Result<String> {
    match (&cli.secret, &cli.secret_file) {
        (Some(s), None) => Ok(s.clone()),
        (None, Some(f)) => Ok(std::fs::read_to_string(f)
            .with_context(|| format!("reading {}", f.display()))?
            .trim()
            .to_string()),
        _ => bail!("give the deployment secret with RUSTYNAIL_SECRET or RUSTYNAIL_SECRET_FILE (one of them)"),
    }
}

async fn real_main(cli: Cli) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let secret = secret(&cli)?;
    let db = db::connect(&cli.database_url).await?;
    let sealer = db::sealer(&db, &secret).await?;
    match cli.cmd {
        Some(Cmd::SetupToken) => {
            match api::ensure_setup_token(&db).await? {
                Some(t) => println!("{t}"),
                None => bail!("users already exist; sign in as an admin instead"),
            }
            Ok(())
        }
        Some(Cmd::Serve) | None => serve(db, sealer, cli.serve).await,
    }
}

fn write_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

async fn serve(db: sqlx::PgPool, sealer: crypto::Sealer, a: ServeArgs) -> Result<()> {
    std::fs::create_dir_all(&a.data_dir).with_context(|| format!("creating {}", a.data_dir.display()))?;
    let ca = ca::Ca::load_or_create(&db, &sealer).await?;
    log::info!("node CA fingerprint (sha256): {}", ca.fingerprint);
    maint::ensure_partitions(&db).await?;

    let token_file = a.data_dir.join("setup-token");
    match api::ensure_setup_token(&db).await? {
        Some(t) => {
            write_private(&token_file, t.as_bytes())?;
            log::warn!(
                "no users yet: create the first admin with the one-time setup token in {} (POST /api/setup)",
                token_file.display()
            );
        }
        None => {
            let _ = std::fs::remove_file(&token_file);
        }
    }

    let (cert, key) = match (&a.tls_cert, &a.tls_key) {
        (Some(c), Some(k)) => (std::fs::read(c)?, std::fs::read(k)?),
        _ => {
            let (c, k) = (a.data_dir.join("https.crt"), a.data_dir.join("https.key"));
            if !c.exists() || !k.exists() {
                let (cp, kp) = ca::self_signed_https(&a.https_names)?;
                write_private(&k, kp.as_bytes())?;
                std::fs::write(&c, cp.as_bytes())?;
                log::warn!(
                    "created a self-signed HTTPS certificate for {:?}; replace it with your own",
                    a.https_names
                );
            }
            (std::fs::read(c)?, std::fs::read(k)?)
        }
    };

    let st: AppState = Arc::new(App {
        db: db.clone(),
        sealer,
        ca,
        hub: Hub::default(),
        login_limiter: RateLimiter::new(20, Duration::from_secs(600)),
    });

    tokio::spawn(maint::run(db.clone()));
    let grpc = tokio::spawn(grpc::serve(st.clone(), a.grpc_addr));

    let tls = RustlsConfig::from_pem(cert, key)
        .await
        .context("loading the HTTPS certificate")?;
    let app = api::router(st.clone());
    let handle = axum_server::Handle::new();
    let h2 = handle.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        log::info!("shutting down");
        h2.graceful_shutdown(Some(Duration::from_secs(5)));
    });
    log::info!("HTTPS API listening on {}", a.https_addr);
    let https = axum_server::bind_rustls(a.https_addr, tls)
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>());
    tokio::select! {
        r = https => r.context("HTTPS server")?,
        r = grpc => r.context("gRPC task")?.context("gRPC server")?,
    }
    Ok(())
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("signal handler");
    tokio::select! {
        _ = term.recv() => {},
        _ = tokio::signal::ctrl_c() => {},
    }
}
