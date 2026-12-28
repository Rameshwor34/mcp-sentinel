// MCP Sentinel Graph Neo4j Constraints & Indexes (Migration 003)
CREATE CONSTRAINT agent_id_unique IF NOT EXISTS FOR (a:Agent) REQUIRE a.id IS UNIQUE;
CREATE CONSTRAINT server_id_unique IF NOT EXISTS FOR (s:MCPServer) REQUIRE s.id IS UNIQUE;
CREATE CONSTRAINT tool_id_unique IF NOT EXISTS FOR (t:Tool) REQUIRE t.id IS UNIQUE;
CREATE CONSTRAINT cred_id_unique IF NOT EXISTS FOR (c:Credential) REQUIRE c.id IS UNIQUE;
CREATE CONSTRAINT ds_id_unique IF NOT EXISTS FOR (d:DataSource) REQUIRE d.id IS UNIQUE;

CREATE INDEX agent_tenant_idx IF NOT EXISTS FOR (a:Agent) ON (a.tenant_id);
CREATE INDEX server_risk_idx IF NOT EXISTS FOR (s:MCPServer) ON (s.risk_tier);
CREATE INDEX tool_mutability_idx IF NOT EXISTS FOR (t:Tool) ON (t.mutability);
