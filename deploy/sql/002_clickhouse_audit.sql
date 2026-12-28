-- MCP Sentinel Enterprise ClickHouse Analytics Schema (Migration 002)
CREATE DATABASE IF NOT EXISTS mcp_sentinel;

CREATE TABLE IF NOT EXISTS mcp_sentinel.audit_events (
    ts              DateTime64(3, 'UTC'),
    tenant_id       LowCardinality(String),
    event_id        String,
    agent_id        String,
    server_id       LowCardinality(String),
    tool_name       LowCardinality(String),
    decision        LowCardinality(String),
    reason          String,
    risk_score      Float32,
    dlp_redacted    UInt8,
    latency_ms      Float32,
    entry_hash      FixedString(64)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (tenant_id, server_id, ts)
TTL ts + INTERVAL 2555 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS mcp_sentinel.hourly_kpis
ENGINE = SummingMergeTree
ORDER BY (tenant_id, hour, decision) AS
SELECT
    tenant_id,
    toStartOfHour(ts) AS hour,
    decision,
    count() AS calls,
    sum(dlp_redacted) AS dlp_hits
FROM mcp_sentinel.audit_events
GROUP BY tenant_id, hour, decision;
