"""Cryptographic SHA-256 tool manifest hash pinning & rug-pull drift detector."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .audit import default_db_path
from .models import ToolManifest, utc_now_iso


def compute_manifest_hash(
    server_id: str,
    name: str,
    description: str = "",
    input_schema: Optional[Dict[str, Any]] = None,
) -> str:
    """Compute a deterministic SHA-256 fingerprint over the complete tool definition."""
    canonical = json.dumps(
        {
            "server_id": server_id,
            "name": name,
            "description": description or "",
            "inputSchema": input_schema or {},
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ManifestPinStore:
    """Immutable-history pin store backed by SQLite to detect `listChanged` rug pulls."""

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
                CREATE TABLE IF NOT EXISTS tool_pins (
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    pinned_sha256 TEXT NOT NULL,
                    description TEXT NOT NULL,
                    schema_json TEXT NOT NULL,
                    approved_by TEXT NOT NULL,
                    approved_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PINNED',
                    PRIMARY KEY (server_id, tool_name)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pin_drift_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    expected_sha256 TEXT NOT NULL,
                    observed_sha256 TEXT NOT NULL,
                    detected_at TEXT NOT NULL
                )
                """
            )

    def pin_tool(
        self,
        tool: ToolManifest,
        approved_by: str = "cli-operator",
        force: bool = False,
    ) -> str:
        digest = tool.sha256 or compute_manifest_hash(
            tool.server_id, tool.name, tool.description, tool.input_schema
        )
        tool.sha256 = digest
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT pinned_sha256 FROM tool_pins WHERE server_id=? AND tool_name=?",
                (tool.server_id, tool.name),
            ).fetchone()
            if existing and existing["pinned_sha256"] != digest and not force:
                raise ValueError(
                    f"Manifest drift refused for {tool.server_id}::{tool.name}. "
                    f"Pass force=True after reviewing the diff."
                )
            conn.execute(
                """
                INSERT INTO tool_pins (
                    server_id, tool_name, pinned_sha256, description,
                    schema_json, approved_by, approved_at, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PINNED')
                ON CONFLICT(server_id, tool_name) DO UPDATE SET
                    pinned_sha256=excluded.pinned_sha256,
                    description=excluded.description,
                    schema_json=excluded.schema_json,
                    approved_by=excluded.approved_by,
                    approved_at=excluded.approved_at,
                    status='PINNED'
                """,
                (
                    tool.server_id,
                    tool.name,
                    digest,
                    tool.description,
                    json.dumps(tool.input_schema, sort_keys=True),
                    approved_by,
                    utc_now_iso(),
                ),
            )
        return digest

    def verify_tool(
        self, tool: ToolManifest, auto_pin_new: bool = True
    ) -> Tuple[bool, str, str]:
        """
        Verify a tool manifest against its pinned SHA-256 hash.
        Returns (is_valid, status, pinned_or_observed_hash).
        status in: 'PINNED_OK', 'AUTO_PINNED', 'UNPINNED', 'DRIFT_DETECTED'.
        """
        observed = tool.sha256 or compute_manifest_hash(
            tool.server_id, tool.name, tool.description, tool.input_schema
        )
        tool.sha256 = observed
        with self._connect() as conn:
            row = conn.execute(
                "SELECT pinned_sha256 FROM tool_pins WHERE server_id=? AND tool_name=?",
                (tool.server_id, tool.name),
            ).fetchone()
            if not row:
                if auto_pin_new:
                    self.pin_tool(tool, approved_by="tofu-gateway")
                    return True, "AUTO_PINNED", observed
                return False, "UNPINNED", observed
            pinned = row["pinned_sha256"]
            if pinned == observed:
                return True, "PINNED_OK", pinned
            # Record drift incident & mark DRIFTED
            conn.execute(
                "UPDATE tool_pins SET status='DRIFTED' WHERE server_id=? AND tool_name=?",
                (tool.server_id, tool.name),
            )
            conn.execute(
                """
                INSERT INTO pin_drift_log (
                    server_id, tool_name, expected_sha256, observed_sha256, detected_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (tool.server_id, tool.name, pinned, observed, utc_now_iso()),
            )
            return False, "DRIFT_DETECTED", pinned

    def list_pins(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM tool_pins ORDER BY server_id, tool_name"
            ).fetchall()
        return [dict(r) for r in rows]

    def list_drifts(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM pin_drift_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
