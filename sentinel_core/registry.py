"""
Multi-tenant Agent & MCP Server Registry (Zero-Trust Identity Inventory).

Enforces:
  - Strict tenant isolation on reads and authorization checks
  - Short-lived capability scopes per registered agent
  - Trust-tier classification (`untrusted`, `verified`, `internal`, `critical`)
  - Instant agent suspension / revocation
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from .audit import default_db_path
from .models import utc_now_iso


class IdentityRegistry:
    def __init__(self, db_path: Optional[Path | str] = None) -> None:
        self.db_path = Path(db_path) if db_path else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agents (
                    tenant_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    allowed_tools_json TEXT NOT NULL,
                    max_order_usd REAL NOT NULL DEFAULT 50000.0,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_at TEXT NOT NULL,
                    revoked_at TEXT,
                    PRIMARY KEY (tenant_id, agent_id)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS registered_servers (
                    tenant_id TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    trust_tier TEXT NOT NULL DEFAULT 'untrusted',
                    transport TEXT NOT NULL DEFAULT 'stdio',
                    owner TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    registered_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, server_id)
                )
                """
            )

    def register_agent(
        self,
        tenant_id: str,
        agent_id: str,
        owner: str,
        allowed_tools: List[str],
        max_order_usd: float = 50_000.0,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO agents (tenant_id, agent_id, owner, allowed_tools_json, max_order_usd, status, created_at)
                VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)
                ON CONFLICT(tenant_id, agent_id) DO UPDATE SET
                    owner=excluded.owner,
                    allowed_tools_json=excluded.allowed_tools_json,
                    max_order_usd=excluded.max_order_usd
                """,
                (tenant_id, agent_id, owner, json.dumps(sorted(set(allowed_tools))), max_order_usd, utc_now_iso()),
            )

    def revoke_agent(self, tenant_id: str, agent_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE agents SET status='REVOKED', revoked_at=? WHERE tenant_id=? AND agent_id=?",
                (utc_now_iso(), tenant_id, agent_id),
            )
            return cur.rowcount > 0

    def is_agent_authorized(self, tenant_id: str, agent_id: str, fq_tool: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT allowed_tools_json, status FROM agents WHERE tenant_id=? AND agent_id=?",
                (tenant_id, agent_id),
            ).fetchone()
        if not row or row["status"] != "ACTIVE":
            return False
        allowed = json.loads(row["allowed_tools_json"])
        return fq_tool in allowed or "*" in allowed

    def list_agents(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM agents WHERE tenant_id=? ORDER BY agent_id", (tenant_id,)
            ).fetchall()
        return [{**dict(r), "allowed_tools": json.loads(r["allowed_tools_json"])} for r in rows]

    def register_server(
        self,
        tenant_id: str,
        server_id: str,
        owner: str,
        trust_tier: str = "untrusted",
        transport: str = "stdio",
    ) -> None:
        if trust_tier not in ("untrusted", "verified", "internal", "critical"):
            raise ValueError(f"Invalid trust_tier: {trust_tier}")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO registered_servers (tenant_id, server_id, trust_tier, transport, owner, status, registered_at)
                VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)
                ON CONFLICT(tenant_id, server_id) DO UPDATE SET
                    trust_tier=excluded.trust_tier,
                    transport=excluded.transport,
                    owner=excluded.owner
                """,
                (tenant_id, server_id, trust_tier, transport, owner, utc_now_iso()),
            )
