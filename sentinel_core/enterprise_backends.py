"""
Real Runtime Storage & Distributed State Backends (PostgreSQL + Zero-Dep Redis RESP2).

- `PostgresAuditBackend`: Uses optional `psycopg` driver (`pip install -e .[enterprise]`)
  targeting `deploy/sql/001_postgresql_schema.sql` with multi-tenant RLS (`app.current_tenant_id`).
- `RedisRespClient`: Pure Python stdlib RESP2 TCP client supporting `PING`, `GET`, `SET`,
  `INCR`, `EXPIRE`, `SADD`, `SISMEMBER` so Sentinel shares distributed rate limits, kill
  switches, and taint labels with a live Redis 7 instance without extra pip packages.
- `EnterpriseRuntimeConfig`: Reads `MCP_SENTINEL_*` environment configuration cleanly.
"""

from __future__ import annotations

import json
import os
import socket
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class EnterpriseRuntimeConfig:
    db_path: str = ""
    postgres_dsn: str = ""
    redis_url: str = ""
    vault_addr: str = ""
    vault_token: str = ""
    clickhouse_url: str = ""
    splunk_hec_url: str = ""
    splunk_hec_token: str = ""
    tenant_id: str = "default"
    metadata_only_logs: bool = False

    @classmethod
    def from_env(cls, env: Optional[Dict[str, str]] = None) -> "EnterpriseRuntimeConfig":
        src = env if env is not None else os.environ
        return cls(
            db_path=src.get("MCP_SENTINEL_DB", ""),
            postgres_dsn=src.get("MCP_SENTINEL_PG_DSN", ""),
            redis_url=src.get("MCP_SENTINEL_REDIS_URL", ""),
            vault_addr=src.get("MCP_SENTINEL_VAULT_ADDR", ""),
            vault_token=src.get("MCP_SENTINEL_VAULT_TOKEN", ""),
            clickhouse_url=src.get("MCP_SENTINEL_CLICKHOUSE_URL", ""),
            splunk_hec_url=src.get("MCP_SENTINEL_SPLUNK_HEC_URL", ""),
            splunk_hec_token=src.get("MCP_SENTINEL_SPLUNK_HEC_TOKEN", ""),
            tenant_id=src.get("MCP_SENTINEL_TENANT_ID", "default"),
            metadata_only_logs=src.get("MCP_SENTINEL_METADATA_ONLY", "0").lower() in ("1", "true", "yes"),
        )


class PostgresAuditBackend:
    """PostgreSQL 16+ audit ledger backend aligned to `001_postgresql_schema.sql`."""

    INSERT_SQL = (
        "INSERT INTO audit_events "
        "(event_id, tenant_id, agent_id, server_id, tool_name, decision, reason, "
        "policy_version, pin_sha256, dlp_redacted, risk_score, prev_hash, entry_hash, metadata) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)"
    )

    def __init__(self, dsn: str, tenant_id: str = "default") -> None:
        self.dsn = dsn
        self.tenant_id = tenant_id
        self._conn: Any = None

    @staticmethod
    def driver_available() -> bool:
        try:
            import psycopg  # noqa: F401

            return True
        except ImportError:
            return False

    def build_insert_params(self, event: Dict[str, Any]) -> Tuple[Any, ...]:
        return (
            event["event_id"],
            self.tenant_id,
            event.get("agent_id", "unknown"),
            event.get("server_id", "unknown"),
            event.get("tool_name", ""),
            event.get("decision", "DENY"),
            event.get("reason", ""),
            event.get("policy_version", "v1"),
            event.get("pin_sha256"),
            bool(event.get("dlp_redacted", False)),
            float(event.get("risk_score", 0.0)),
            event.get("prev_hash", "0" * 64),
            event.get("entry_hash", "0" * 64),
            json.dumps(event.get("metadata", {})),
        )

    def connect(self) -> None:
        import psycopg  # type: ignore[import-not-found]

        self._conn = psycopg.connect(self.dsn, autocommit=True)
        with self._conn.cursor() as cur:
            cur.execute("SELECT set_config('app.current_tenant_id', %s, false)", (self.tenant_id,))

    def append(self, event: Dict[str, Any]) -> None:
        if self._conn is None:
            self.connect()
        with self._conn.cursor() as cur:
            cur.execute(self.INSERT_SQL, self.build_insert_params(event))

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None


# ---------------------------------------------------------------------------
# Pure-Stdlib Redis RESP2 Client (Distributed Rate Limits, Kill Switch & Taint)
# ---------------------------------------------------------------------------
def _encode_resp_command(*parts: str) -> bytes:
    buf = [f"*{len(parts)}\r\n".encode("utf-8")]
    for p in parts:
        raw = p.encode("utf-8")
        buf.append(f"${len(raw)}\r\n".encode("utf-8"))
        buf.append(raw + b"\r\n")
    return b"".join(buf)


def _read_resp_reply(sock_file: Any) -> Any:
    line = sock_file.readline()
    if not line:
        raise ConnectionError("redis_eof")
    prefix = line[:1]
    body = line[1:].rstrip(b"\r\n")
    if prefix == b"+":
        return body.decode("utf-8", errors="replace")
    if prefix == b":":
        return int(body)
    if prefix == b"-":
        raise RuntimeError(body.decode("utf-8", errors="replace"))
    if prefix == b"$":
        length = int(body)
        if length == -1:
            return None
        data = sock_file.read(length + 2)
        return data[:-2].decode("utf-8", errors="replace")
    if prefix == b"*":
        count = int(body)
        if count == -1:
            return None
        return [_read_resp_reply(sock_file) for _ in range(count)]
    return body.decode("utf-8", errors="replace")


class RedisRespClient:
    """Zero-dependency Redis RESP2 TCP client."""

    def __init__(self, host: str = "127.0.0.1", port: int = 6379, timeout: float = 3.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout

    def execute(self, *args: str) -> Any:
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(_encode_resp_command(*args))
            f = sock.makefile("rb")
            return _read_resp_reply(f)

    def ping(self) -> bool:
        return self.execute("PING") == "PONG"

    def set(self, key: str, value: str, ex: Optional[int] = None) -> bool:
        args: List[str] = ["SET", key, value]
        if ex is not None:
            args.extend(["EX", str(int(ex))])
        return self.execute(*args) == "OK"

    def get(self, key: str) -> Optional[str]:
        val = self.execute("GET", key)
        return str(val) if val is not None else None

    def incr_with_ttl(self, key: str, ttl_sec: int) -> int:
        count = int(self.execute("INCR", key))
        if count == 1:
            self.execute("EXPIRE", key, str(int(ttl_sec)))
        return count

    def set_kill_switch(self, server_id: str, halted: bool = True) -> None:
        self.set(f"sentinel:kill:{server_id}", "1" if halted else "0")

    def is_killed(self, server_id: str) -> bool:
        return self.get(f"sentinel:kill:{server_id}") == "1" or self.get("sentinel:kill:*") == "1"

    def allow_rate(self, bucket_key: str, max_requests: int, window_sec: int = 1) -> bool:
        return self.incr_with_ttl(f"sentinel:rl:{bucket_key}", window_sec) <= max_requests
