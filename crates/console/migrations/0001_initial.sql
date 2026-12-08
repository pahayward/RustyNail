-- RustyNail console schema.

CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'readonly')),
    disabled      BOOLEAN NOT NULL DEFAULT FALSE,
    -- TOTP secret, sealed with the deployment secret.
    totp_sealed   BYTEA,
    totp_enabled  BOOLEAN NOT NULL DEFAULT FALSE,
    totp_last_step BIGINT NOT NULL DEFAULT 0,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    password_changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    token_hash  TEXT PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    ip          TEXT,
    user_agent  TEXT
);
CREATE INDEX sessions_user ON sessions(user_id);

-- One-time token that creates the first admin.
CREATE TABLE setup_token (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    token_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Append-only: the trigger below refuses UPDATE and DELETE.
CREATE TABLE audit_log (
    id        BIGSERIAL PRIMARY KEY,
    at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id   BIGINT,
    username  TEXT,
    ip        TEXT,
    action    TEXT NOT NULL,
    target    TEXT,
    success   BOOLEAN NOT NULL DEFAULT TRUE,
    detail    JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX audit_at ON audit_log(at DESC);

CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- The node CA. The key is sealed (AES-256-GCM) with a key derived from the
-- deployment secret (Argon2id, salt below).
CREATE TABLE ca (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    cert_pem   TEXT NOT NULL,
    key_sealed BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE secret_salt (
    id   INTEGER PRIMARY KEY CHECK (id = 1),
    salt BYTEA NOT NULL,
    -- Sealed known value: detects a wrong deployment secret at start.
    check_sealed BYTEA NOT NULL
);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value JSONB NOT NULL
);

CREATE TABLE node_groups (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE policies (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    draft            JSONB NOT NULL,
    draft_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    draft_updated_by TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE policy_versions (
    id         BIGSERIAL PRIMARY KEY,
    policy_id  BIGINT NOT NULL REFERENCES policies(id) ON DELETE RESTRICT,
    number     INTEGER NOT NULL,
    -- Canonical JSON exactly as sent to nodes; hash = sha256(body).
    body       TEXT NOT NULL,
    hash       TEXT NOT NULL,
    comment    TEXT NOT NULL DEFAULT '',
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (policy_id, number)
);

CREATE TABLE nodes (
    id             UUID PRIMARY KEY,
    name           TEXT NOT NULL,
    hostname       TEXT NOT NULL DEFAULT '',
    group_id       BIGINT REFERENCES node_groups(id) ON DELETE SET NULL,
    agent_version  TEXT NOT NULL DEFAULT '',
    enrolled_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen      TIMESTAMPTZ,
    revoked        BOOLEAN NOT NULL DEFAULT FALSE,
    interfaces     JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- What the node enforces, as it last reported.
    active_version_id BIGINT REFERENCES policy_versions(id) ON DELETE SET NULL,
    active_hash    TEXT NOT NULL DEFAULT '',
    -- What the console wants it to enforce, and how far that got:
    -- none, pending, sent, applied, confirmed, failed, rolled_back.
    desired_version_id BIGINT REFERENCES policy_versions(id) ON DELETE SET NULL,
    deploy_state   TEXT NOT NULL DEFAULT 'none',
    deploy_error   TEXT NOT NULL DEFAULT '',
    deploy_updated_at TIMESTAMPTZ,
    deployment_id  BIGINT,
    confirm_timeout_secs INTEGER NOT NULL DEFAULT 60,
    -- Flow table gauges from the last stats batch.
    flows_established INTEGER NOT NULL DEFAULT 0,
    flows_half_open   INTEGER NOT NULL DEFAULT 0,
    capacity_established INTEGER NOT NULL DEFAULT 0,
    capacity_half_open   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE node_certs (
    fingerprint TEXT PRIMARY KEY,           -- sha256 of the DER certificate, hex
    node_id     UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    serial      TEXT NOT NULL,
    not_after   TIMESTAMPTZ NOT NULL,
    revoked     BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX node_certs_node ON node_certs(node_id);

CREATE TABLE join_tokens (
    id          BIGSERIAL PRIMARY KEY,
    token_hash  TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    group_id    BIGINT REFERENCES node_groups(id) ON DELETE SET NULL,
    created_by  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    node_id     UUID
);

CREATE TABLE deployments (
    id          BIGSERIAL PRIMARY KEY,
    version_id  BIGINT NOT NULL REFERENCES policy_versions(id) ON DELETE RESTRICT,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('all', 'group', 'node')),
    target_id   TEXT,
    confirm_timeout_secs INTEGER NOT NULL,
    node_ids    UUID[] NOT NULL,
    created_by  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Metrics: increments per node, per minute (partitioned by day) and per hour.
-- `name` is a counter name (rx_packets, blocked_default_deny, ...) or rule:<id>.
CREATE TABLE metrics_1m (
    node_id UUID NOT NULL,
    ts      TIMESTAMPTZ NOT NULL,
    name    TEXT NOT NULL,
    value   BIGINT NOT NULL,
    PRIMARY KEY (node_id, ts, name)
) PARTITION BY RANGE (ts);

CREATE TABLE metrics_1h (
    node_id UUID NOT NULL,
    ts      TIMESTAMPTZ NOT NULL,
    name    TEXT NOT NULL,
    value   BIGINT NOT NULL,
    PRIMARY KEY (node_id, ts, name)
);
CREATE INDEX metrics_1h_ts ON metrics_1h(ts);

-- Data-plane events (drops and rejects), partitioned by day.
CREATE TABLE events (
    id      BIGSERIAL,
    ts      TIMESTAMPTZ NOT NULL,
    node_id UUID NOT NULL,
    kind    TEXT NOT NULL,
    reason  TEXT NOT NULL,
    rule_id BIGINT NOT NULL DEFAULT 0,
    ifname  TEXT NOT NULL DEFAULT '',
    proto   TEXT NOT NULL,
    src     INET NOT NULL,
    dst     INET NOT NULL,
    sport   INTEGER NOT NULL DEFAULT 0,
    dport   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts);
CREATE INDEX events_ts ON events(ts DESC);
CREATE INDEX events_src ON events(src);
