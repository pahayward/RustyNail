//! Node <-> console protocol (gRPC over mutual TLS; the node dials out).

#![allow(clippy::all)]

tonic::include_proto!("rustynail.v1");

/// Name in the console's gRPC server certificate. Nodes trust only the
/// console CA (pinned by fingerprint at enrollment), so a fixed name works
/// whatever address the console is reached on.
pub const SERVER_NAME: &str = "rustynail-console";

/// Join tokens look like `rn1.<secret>.<sha256 of the CA certificate, hex>`.
pub const TOKEN_PREFIX: &str = "rn1";
