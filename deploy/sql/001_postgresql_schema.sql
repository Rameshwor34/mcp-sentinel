-- MCP Sentinel Enterprise PostgreSQL 16+ / TimescaleDB Schema (Migration 001)
-- Includes multi-tenant Row-Level Security (RLS), hash-chained audit ledger,
-- partitioning, policy bundles, waivers, legal holds, and usage metering.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id       TEXT PRIMARY KEY,
    display_name    TEXT NOT NULL,
    data_region     TEXT NOT NULL CHECK (data_region IN ('us', 'eu', 'uk', 'apac')),
    tier            TEXT NOT NULL DEFAULT 'enterprise',
    quota_agents    INTEGER NOT NULL DEFAULT 1000,
    active          BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS identities (
    identity_id     TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id),
    principal       TEXT NOT NULL,
    email           TEXT,
    provider        TEXT NOT NULL, -- oidc | saml | entra_id | spiffe | service_account
    roles           JSONB NOT NULL DEFAULT '[]'::jsonb,
    groups          JSONB NOT NULL DEFAULT '[]'::jsonb,
    active          BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, principal)
);

CREATE TABLE IF NOT EXISTS service_accounts (
    account_id              TEXT PRIMARY KEY,
    tenant_id               TEXT NOT NULL REFERENCES tenants(tenant_id),
    owner_email             TEXT NOT NULL,
    rotation_interval_days  INTEGER NOT NULL DEFAULT 90,
    last_rotated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at              TIMESTAMPTZ NOT NULL,
    active                  BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS mcp_servers (
    server_id       TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id),
    transport       TEXT NOT NULL CHECK (transport IN ('stdio', 'streamable_http', 'sse', 'websocket', 'grpc')),
    endpoint_or_cmd TEXT NOT NULL,
    owner_email     TEXT NOT NULL,
    cost_center     TEXT,
    risk_tier       TEXT NOT NULL DEFAULT 'MEDIUM',
    approval_status TEXT NOT NULL DEFAULT 'pending' CHECK (approval_status IN ('pending', 'approved', 'deprecated', 'quarantined')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tool_pins (
    pin_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id),
    server_id       TEXT NOT NULL REFERENCES mcp_servers(server_id),
    tool_name       TEXT NOT NULL,
    manifest_sha256 CHAR(64) NOT NULL,
    schema_json     JSONB NOT NULL,
    pinned_by       TEXT NOT NULL,
    pinned_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, server_id, tool_name)
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id        TEXT NOT NULL,
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id),
    seq             BIGSERIAL NOT NULL,
    ts              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    agent_id        TEXT NOT NULL,
    server_id       TEXT NOT NULL,
    tool_name       TEXT NOT NULL,
    decision        TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY', 'REQUIRE_HITL')),
    reason          TEXT NOT NULL,
    policy_version  TEXT NOT NULL,
    pin_sha256      CHAR(64),
    dlp_redacted    BOOLEAN NOT NULL DEFAULT FALSE,
    risk_score      DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    prev_hash       CHAR(64) NOT NULL,
    entry_hash      CHAR(64) NOT NULL,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (ts, event_id)
) PARTITION BY RANGE (ts);

CREATE TABLE IF NOT EXISTS audit_events_default PARTITION OF audit_events DEFAULT;
CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts ON audit_events (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_events (decision, ts DESC);

CREATE TABLE IF NOT EXISTS hitl_approvals (
    request_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id),
    server_id       TEXT NOT NULL,
    tool_name       TEXT NOT NULL,
    requester       TEXT NOT NULL,
    masked_args     JSONB NOT NULL DEFAULT '{}'::jsonb,
    risk_score      DOUBLE PRECISION NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    approvers       JSONB NOT NULL DEFAULT '[]'::jsonb,
    required_count  INTEGER NOT NULL DEFAULT 1,
    justification   TEXT,
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS policy_bundles (
    bundle_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id),
    version         TEXT NOT NULL,
    bundle_sha256   CHAR(64) NOT NULL,
    signature       TEXT NOT NULL,
    signer_key_id   TEXT NOT NULL,
    active          BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, version)
);

CREATE TABLE IF NOT EXISTS policy_waivers (
    waiver_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id),
    rule_id         TEXT NOT NULL,
    principal       TEXT NOT NULL,
    ticket_id       TEXT NOT NULL,
    approved_by     TEXT NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS legal_holds (
    hold_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id),
    session_id      TEXT NOT NULL,
    matter_id       TEXT NOT NULL,
    placed_by       TEXT NOT NULL,
    placed_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    released_at     TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS usage_metering (
    tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id),
    business_unit   TEXT NOT NULL,
    window_hour     TIMESTAMPTZ NOT NULL,
    tool_calls      BIGINT NOT NULL DEFAULT 0,
    blocked_calls   BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, business_unit, window_hour)
);

-- Enable tenant Row-Level Security (RLS) across core tables
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE tool_pins ENABLE ROW LEVEL SECURITY;
ALTER TABLE hitl_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE legal_holds ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_audit ON audit_events;
CREATE POLICY tenant_isolation_audit ON audit_events
    USING (tenant_id = current_setting('app.current_tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_pins ON tool_pins;
CREATE POLICY tenant_isolation_pins ON tool_pins
    USING (tenant_id = current_setting('app.current_tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_hitl ON hitl_approvals;
CREATE POLICY tenant_isolation_hitl ON hitl_approvals
    USING (tenant_id = current_setting('app.current_tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation_holds ON legal_holds;
CREATE POLICY tenant_isolation_holds ON legal_holds
    USING (tenant_id = current_setting('app.current_tenant_id', true));
