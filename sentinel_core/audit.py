"""Tamper-evident SHA-256 hash-chained SQLite audit ledger."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from .models import AuditVerification, SecurityEvent

GENESIS_HASH = "0" * 64


def default_db_path() -> Path:
    custom = os.environ.get("MCP_SENTINEL_DB")
    if custom:
        return Path(custom)
    base = Path.home() / ".sentinel"
    base.mkdir(parents=True, exist_ok=True)
    return base / "sentinel.db"


def compute_event_hash(payload: Dict[str, Any], prev_hash: str) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()
    return digest


class AuditLedger:
    """Append-only SQLite audit log where every event commits to the previous hash."""

    def __init__(self, db_path: Optional[Path | str] = None, *, metadata_only: bool = False) -> None:
        self.metadata_only = metadata_only
        self.db_path = Path(db_path) if db_path else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS security_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    trace_id TEXT NOT NULL,
                    ts TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    method TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    pinned_match INTEGER NOT NULL,
                    session_taint_json TEXT NOT NULL,
                    redacted_count INTEGER NOT NULL,
                    args_redacted_json TEXT NOT NULL,
                    gateway_latency_ms REAL NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(ts DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_server ON security_events(server_id)"
            )

    def _hashable_payload(self, event: SecurityEvent) -> Dict[str, Any]:
        return {
            "event_id": event.event_id,
            "trace_id": event.trace_id,
            "ts": event.ts,
            "agent_id": event.agent_id,
            "server_id": event.server_id,
            "tool_name": event.tool_name,
            "method": event.method,
            "decision": event.decision.value,
            "rule_id": event.rule_id,
            "reasons": event.reasons,
            "manifest_sha256": event.manifest_sha256,
            "pinned_match": bool(event.pinned_match),
            "session_taint": event.session_taint,
            "redacted_count": event.redacted_count,
            "args_redacted": event.args_redacted,
            "gateway_latency_ms": round(event.gateway_latency_ms, 4),
        }

    def append(self, event: SecurityEvent) -> SecurityEvent:
        if self.metadata_only:
            # Minimize before computing the chain, including dynamic reason text.
            from dataclasses import replace
            event = replace(event, args_redacted={}, reasons=[], session_taint=["tainted"] if event.session_taint else [])
        with self._connect() as conn:
            # Serialize head selection and insertion across gateway processes.
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT event_hash FROM security_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["event_hash"] if row else GENESIS_HASH
            event.prev_hash = prev_hash
            event.event_hash = compute_event_hash(self._hashable_payload(event), prev_hash)
            conn.execute(
                """
                INSERT INTO security_events (
                    event_id, trace_id, ts, agent_id, server_id, tool_name, method,
                    decision, rule_id, reasons_json, manifest_sha256, pinned_match,
                    session_taint_json, redacted_count, args_redacted_json,
                    gateway_latency_ms, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.trace_id,
                    event.ts,
                    event.agent_id,
                    event.server_id,
                    event.tool_name,
                    event.method,
                    event.decision.value,
                    event.rule_id,
                    json.dumps(event.reasons),
                    event.manifest_sha256,
                    1 if event.pinned_match else 0,
                    json.dumps(event.session_taint),
                    event.redacted_count,
                    json.dumps(event.args_redacted),
                    round(event.gateway_latency_ms, 4),
                    event.prev_hash,
                    event.event_hash,
                ),
            )
        return event

    def list_events(self, limit: int = 100, *, before: int | None = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            where = " WHERE seq < ?" if before is not None else ""
            params = (before, limit) if before is not None else (limit,)
            rows = conn.execute("SELECT * FROM security_events" + where +
                                " ORDER BY seq DESC LIMIT ?", params).fetchall()
        results: List[Dict[str, Any]] = []
        for r in rows:
            results.append(
                {
                    "seq": r["seq"],
                    "event_id": r["event_id"],
                    "trace_id": r["trace_id"],
                    "ts": r["ts"],
                    "agent_id": r["agent_id"],
                    "server_id": r["server_id"],
                    "tool_name": r["tool_name"],
                    "method": r["method"],
                    "decision": r["decision"],
                    "rule_id": r["rule_id"],
                    "reasons": json.loads(r["reasons_json"]),
                    "manifest_sha256": r["manifest_sha256"],
                    "pinned_match": bool(r["pinned_match"]),
                    "session_taint": json.loads(r["session_taint_json"]),
                    "redacted_count": r["redacted_count"],
                    "args_redacted": json.loads(r["args_redacted_json"]),
                    "gateway_latency_ms": r["gateway_latency_ms"],
                    "prev_hash": r["prev_hash"],
                    "event_hash": r["event_hash"],
                }
            )
        return results

    def verify_chain(self, progress=None) -> AuditVerification:
        with self._connect() as conn:
            conn.execute("BEGIN")
            return self.verify_connection(conn, progress)

    @staticmethod
    def verify_connection(conn, progress=None) -> AuditVerification:
        total = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
        rows = conn.execute("SELECT * FROM security_events ORDER BY seq ASC")
        expected_prev = GENESIS_HASH
        for idx, r in enumerate(rows):
            if progress and (idx % 1000 == 0 or idx+1 == total):
                progress(idx+1, total)
            payload = {
                "event_id": r["event_id"],
                "trace_id": r["trace_id"],
                "ts": r["ts"],
                "agent_id": r["agent_id"],
                "server_id": r["server_id"],
                "tool_name": r["tool_name"],
                "method": r["method"],
                "decision": r["decision"],
                "rule_id": r["rule_id"],
                "reasons": json.loads(r["reasons_json"]),
                "manifest_sha256": r["manifest_sha256"],
                "pinned_match": bool(r["pinned_match"]),
                "session_taint": json.loads(r["session_taint_json"]),
                "redacted_count": r["redacted_count"],
                "args_redacted": json.loads(r["args_redacted_json"]),
                "gateway_latency_ms": round(r["gateway_latency_ms"], 4),
            }
            if r["prev_hash"] != expected_prev:
                return AuditVerification(
                    valid=False,
                    total_events=total,
                    broken_at_index=idx,
                    expected_hash=expected_prev,
                    actual_hash=r["prev_hash"],
                    message=f"prev_hash mismatch at seq={r['seq']} (event_id={r['event_id']})",
                )
            recomputed = compute_event_hash(payload, expected_prev)
            if recomputed != r["event_hash"]:
                return AuditVerification(
                    valid=False,
                    total_events=total,
                    broken_at_index=idx,
                    expected_hash=recomputed,
                    actual_hash=r["event_hash"],
                    message=f"event_hash tampering detected at seq={r['seq']} (event_id={r['event_id']})",
                )
            expected_prev = r["event_hash"]

        return AuditVerification(
            valid=True,
            total_events=total,
            message=f"Hash chain intact across {total} event(s).",
        )
