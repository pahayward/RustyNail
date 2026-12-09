//! gRPC over mutual TLS for nodes. Enrollment needs no client certificate
//! (the join token authorises it); every other call needs a current node
//! certificate issued by the console CA and not revoked.

use std::{net::SocketAddr, pin::Pin, time::Duration};

use anyhow::Result;
use rustynail_proto::{
    ConfirmRequest, ConfirmResponse, ConsoleMessage, EnrollRequest, EnrollResponse, NodeMessage,
    RenewRequest, RenewResponse,
    enrollment_server::{Enrollment, EnrollmentServer},
    node_message,
    node_server::{Node, NodeServer},
};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tonic::{
    Request, Response, Status, Streaming,
    transport::{Certificate, Identity, Server, ServerTlsConfig},
};
use uuid::Uuid;

use crate::{
    crypto::{self, sha256_hex},
    db::{Actor, audit},
    state::AppState,
    sync,
};

pub async fn serve(st: AppState, addr: SocketAddr) -> Result<()> {
    let (chain, key) = st.ca.server_identity()?;
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(chain, key))
        .client_ca_root(Certificate::from_pem(&st.ca.cert_pem))
        .client_auth_optional(true);
    log::info!("node gRPC listening on {addr}");
    Server::builder()
        .tls_config(tls)?
        .http2_keepalive_interval(Some(Duration::from_secs(20)))
        .http2_keepalive_timeout(Some(Duration::from_secs(10)))
        .timeout(Duration::from_secs(3600 * 24 * 365))
        .add_service(EnrollmentServer::new(EnrollSvc { st: st.clone() }))
        .add_service(NodeServer::new(NodeSvc { st }))
        .serve(addr)
        .await?;
    Ok(())
}

fn node_actor(node: Uuid, ip: Option<SocketAddr>) -> Actor {
    Actor {
        user_id: None,
        username: Some(format!("node:{node}")),
        ip: ip.map(|a| a.ip().to_string()),
    }
}

fn internal(e: impl std::fmt::Display) -> Status {
    log::error!("gRPC: {e}");
    Status::internal("internal error")
}

pub struct EnrollSvc {
    st: AppState,
}

#[tonic::async_trait]
impl Enrollment for EnrollSvc {
    async fn enroll(&self, req: Request<EnrollRequest>) -> Result<Response<EnrollResponse>, Status> {
        let st = &self.st;
        let remote = req.remote_addr();
        if let Some(a) = remote
            && !st.login_limiter.check(a.ip())
        {
            return Err(Status::resource_exhausted("too many attempts"));
        }
        let r = req.into_inner();
        let anon = Actor {
            ip: remote.map(|a| a.ip().to_string()),
            username: Some(format!(
                "enroll:{}",
                r.hostname.chars().take(64).collect::<String>()
            )),
            ..Default::default()
        };
        let (secret, fp) =
            crypto::parse_join_token(&r.token).map_err(|e| Status::invalid_argument(e.to_string()))?;
        if fp != st.ca.fingerprint {
            return Err(Status::invalid_argument(
                "join token is for a different console CA",
            ));
        }
        let mut tx = st.db.begin().await.map_err(internal)?;
        let tok: Option<(i64, Option<i64>)> = sqlx::query_as(
            "SELECT id, group_id FROM join_tokens
              WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() FOR UPDATE",
        )
        .bind(sha256_hex(secret.as_bytes()))
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?;
        let Some((token_id, group_id)) = tok else {
            drop(tx);
            audit(
                &st.db,
                &anon,
                "node.enroll",
                None,
                false,
                json!({"reason": "invalid, used or expired token"}),
            )
            .await;
            return Err(Status::permission_denied(
                "join token is invalid, used or expired",
            ));
        };
        let node = Uuid::new_v4();
        let issued = st
            .ca
            .sign_node(&r.csr_pem, node)
            .map_err(|e| Status::invalid_argument(format!("{e:#}")))?;
        let hostname: String = r.hostname.chars().take(100).collect();
        let name = if hostname.is_empty() {
            format!("node-{}", &node.to_string()[..8])
        } else {
            hostname.clone()
        };
        let not_after =
            chrono::DateTime::from_timestamp(issued.not_after.unix_timestamp(), 0).unwrap_or_default();
        sqlx::query(
            "INSERT INTO nodes (id, name, hostname, group_id, agent_version) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(node)
        .bind(&name)
        .bind(&hostname)
        .bind(group_id)
        .bind(r.agent_version.chars().take(64).collect::<String>())
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        sqlx::query(
            "INSERT INTO node_certs (fingerprint, node_id, serial, not_after) VALUES ($1, $2, $3, $4)",
        )
        .bind(&issued.fingerprint)
        .bind(node)
        .bind(&issued.serial)
        .bind(not_after)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        sqlx::query("UPDATE join_tokens SET used_at = now(), node_id = $2 WHERE id = $1")
            .bind(token_id)
            .bind(node)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        audit(
            &st.db,
            &node_actor(node, remote),
            "node.enroll",
            Some(format!("node:{node}")),
            true,
            json!({"hostname": hostname, "join_token": token_id}),
        )
        .await;
        log::info!("node {node} ({name}) enrolled");
        Ok(Response::new(EnrollResponse {
            node_id: node.to_string(),
            cert_pem: issued.cert_pem,
            ca_pem: st.ca.cert_pem.clone(),
            not_after_unix: issued.not_after.unix_timestamp().max(0) as u64,
        }))
    }
}

pub struct NodeSvc {
    st: AppState,
}

impl NodeSvc {
    /// The node behind the client certificate, if that certificate is current.
    async fn node_of<T>(&self, req: &Request<T>) -> Result<Uuid, Status> {
        let certs = req
            .peer_certs()
            .ok_or_else(|| Status::unauthenticated("client certificate required"))?;
        let leaf = certs
            .first()
            .ok_or_else(|| Status::unauthenticated("client certificate required"))?;
        let fp = sha256_hex(leaf.as_ref());
        let node: Option<Uuid> = sqlx::query_scalar(
            "SELECT c.node_id FROM node_certs c JOIN nodes n ON n.id = c.node_id
              WHERE c.fingerprint = $1 AND NOT c.revoked AND NOT n.revoked AND c.not_after > now()",
        )
        .bind(fp)
        .fetch_optional(&self.st.db)
        .await
        .map_err(internal)?;
        node.ok_or_else(|| Status::permission_denied("node certificate is revoked, expired or unknown"))
    }
}

type SessionStream = Pin<Box<dyn Stream<Item = Result<ConsoleMessage, Status>> + Send>>;

#[tonic::async_trait]
impl Node for NodeSvc {
    type SessionStream = SessionStream;

    async fn session(&self, req: Request<Streaming<NodeMessage>>) -> Result<Response<SessionStream>, Status> {
        let node = self.node_of(&req).await?;
        let mut inbound = req.into_inner();
        let (tx, mut rx) = mpsc::channel(64);
        let (conn_id, cancel) = self.st.hub.register(node, tx);
        let (out_tx, out_rx) = mpsc::channel(64);
        log::info!("node {node} connected");

        // Outbound: forward until the connection is replaced or revoked.
        let c2 = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = c2.cancelled() => break,
                    m = rx.recv() => match m {
                        Some(m) => if out_tx.send(m).await.is_err() { break },
                        None => break,
                    },
                }
            }
        });

        // Inbound: reports from the node.
        let st = self.st.clone();
        tokio::spawn(async move {
            loop {
                let m = tokio::select! {
                    _ = cancel.cancelled() => break,
                    m = inbound.message() => m,
                };
                let msg = match m {
                    Ok(Some(NodeMessage { msg: Some(m) })) => m,
                    Ok(Some(_)) => continue,
                    Ok(None) => break,
                    Err(e) => {
                        log::info!("node {node} stream ended: {}", e.message());
                        break;
                    }
                };
                let r = match &msg {
                    node_message::Msg::Hello(h) => sync::on_hello(&st, node, h).await,
                    node_message::Msg::ApplyResult(a) => sync::on_apply_result(&st, node, a).await,
                    node_message::Msg::Stats(s) => sync::on_stats(&st, node, s).await,
                    node_message::Msg::Events(e) => sync::on_events(&st, node, e).await,
                    node_message::Msg::Heartbeat(_) => {
                        sqlx::query("UPDATE nodes SET last_seen = now() WHERE id = $1")
                            .bind(node)
                            .execute(&st.db)
                            .await
                            .map(|_| ())
                            .map_err(Into::into)
                    }
                };
                if let Err(e) = r {
                    log::error!("node {node}: handling report: {e:#}");
                }
            }
            cancel.cancel();
            st.hub.unregister(node, conn_id);
            log::info!("node {node} disconnected");
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    async fn confirm(&self, req: Request<ConfirmRequest>) -> Result<Response<ConfirmResponse>, Status> {
        let node = self.node_of(&req).await?;
        let r = req.into_inner();
        let (ok, reason) = sync::confirm(&self.st, node, r.version_id, &r.hash)
            .await
            .map_err(internal)?;
        Ok(Response::new(ConfirmResponse { ok, reason }))
    }

    async fn renew(&self, req: Request<RenewRequest>) -> Result<Response<RenewResponse>, Status> {
        let node = self.node_of(&req).await?;
        let remote = req.remote_addr();
        let r = req.into_inner();
        let issued = self
            .st
            .ca
            .sign_node(&r.csr_pem, node)
            .map_err(|e| Status::invalid_argument(format!("{e:#}")))?;
        let not_after =
            chrono::DateTime::from_timestamp(issued.not_after.unix_timestamp(), 0).unwrap_or_default();
        sqlx::query(
            "INSERT INTO node_certs (fingerprint, node_id, serial, not_after) VALUES ($1, $2, $3, $4)",
        )
        .bind(&issued.fingerprint)
        .bind(node)
        .bind(&issued.serial)
        .bind(not_after)
        .execute(&self.st.db)
        .await
        .map_err(internal)?;
        // Older certificates stop working a day later (a grace period in case
        // this response is lost and the node retries with its old one).
        sqlx::query(
            "UPDATE node_certs SET not_after = LEAST(not_after, now() + interval '1 day')
              WHERE node_id = $1 AND fingerprint <> $2",
        )
        .bind(node)
        .bind(&issued.fingerprint)
        .execute(&self.st.db)
        .await
        .map_err(internal)?;
        audit(
            &self.st.db,
            &node_actor(node, remote),
            "node.renew_certificate",
            Some(format!("node:{node}")),
            true,
            json!({"serial": issued.serial}),
        )
        .await;
        Ok(Response::new(RenewResponse {
            cert_pem: issued.cert_pem,
            not_after_unix: issued.not_after.unix_timestamp().max(0) as u64,
        }))
    }
}
