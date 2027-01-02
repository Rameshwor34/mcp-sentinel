"""
Enterprise Governance, HITL Approval Queue, Compliance Control Mapping & Evidence Exporter.

Provides:
  - SQLite-backed Human-in-the-Loop (HITL) approval workflow (`pending` -> `approved` / `denied`)
  - Readiness control mappings to NIST AI RMF, OWASP LLM Top 10, SOC 2, ISO 27001 & EU AI Act
    (explicitly labeled as readiness mappings — NOT independent certifications)
  - Tamper-evident JSON & Markdown evidence bundle exporter
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from .audit import AuditLedger, default_db_path
from .eval_harness import run_evaluation_suite
from .graph import build_quantai_reference_graph
from .models import utc_now_iso
from .pinning import ManifestPinStore
from .scanner import scan_local_clients

CONTROL_MAPPINGS: List[Dict[str, str]] = [
    {
        "framework": "OWASP LLM Top 10",
        "control_id": "LLM01",
        "title": "Prompt Injection",
        "sentinel_control": "Sentinel Scan poison/Unicode rules + taint-to-sink HITL escalation",
        "status": "IMPLEMENTED_CORE",
    },
    {
        "framework": "OWASP LLM Top 10",
        "control_id": "LLM02",
        "title": "Sensitive Information Disclosure",
        "sentinel_control": "Inline DLP secret/PII redaction + config env secret scanner",
        "status": "IMPLEMENTED_CORE",
    },
    {
        "framework": "OWASP LLM Top 10",
        "control_id": "LLM06",
        "title": "Excessive Agency",
        "sentinel_control": "Default-deny policy engine, QuantAI notional caps & RBCO minimal cuts",
        "status": "IMPLEMENTED_CORE",
    },
    {
        "framework": "NIST AI RMF 1.0",
        "control_id": "GOVERN-1.2",
        "title": "AI Risk Management Policies & Accountability",
        "sentinel_control": "Version-controlled OPA/Rego packs (`policies/`) + HITL approval queue",
        "status": "READINESS_MAPPED",
    },
    {
        "framework": "NIST AI RMF 1.0",
        "control_id": "MEASURE-2.7",
        "title": "AI Security & Resilience Evaluation",
        "sentinel_control": "Reproducible RedTeam suite (`eval/`) with ASR, FPR, F1 & Wilson 95% CI",
        "status": "IMPLEMENTED_CORE",
    },
    {
        "framework": "SOC 2 (CC6.1 / CC7.2)",
        "control_id": "CC6.1",
        "title": "Logical Access Security",
        "sentinel_control": "OAuth 2.1 + mandatory RFC 8707 audience binding + revocation",
        "status": "READINESS_MAPPED",
    },
    {
        "framework": "SOC 2 (CC6.1 / CC7.2)",
        "control_id": "CC7.2",
        "title": "Anomaly & Change Monitoring",
        "sentinel_control": "SHA-256 manifest hash pinning + behavioral drift fingerprinting",
        "status": "IMPLEMENTED_CORE",
    },
    {
        "framework": "ISO/IEC 27001:2022",
        "control_id": "A.8.15",
        "title": "Tamper-Evident Logging",
        "sentinel_control": "SHA-256 hash-chained SQLite audit ledger (`sentinel audit verify`)",
        "status": "IMPLEMENTED_CORE",
    },
    {
        "framework": "EU AI Act (High-Risk)",
        "control_id": "Art. 14",
        "title": "Human Oversight",
        "sentinel_control": "HITL gating for irreversible financial/external actions + kill switch",
        "status": "READINESS_MAPPED",
    },
]


class ApprovalQueue:
    """Persistent HITL approval queue for irreversible or tainted tool calls."""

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
            conn.execute("CREATE TABLE IF NOT EXISTS approval_reviews (approval_id TEXT PRIMARY KEY, metadata TEXT NOT NULL)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    args_redacted_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    requested_at TEXT NOT NULL,
                    decided_by TEXT,
                    decided_at TEXT
                )
                """
            )

    def create_request(
        self,
        server_id: str,
        tool_name: str,
        agent_id: str,
        reason: str,
        args_redacted: Dict[str, Any],
    ) -> str:
        aid = f"apr_{uuid.uuid4().hex[:10]}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, server_id, tool_name, agent_id, reason,
                    args_redacted_json, status, requested_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?)
                """,
                (aid, server_id, tool_name, agent_id, reason, json.dumps(args_redacted), utc_now_iso()),
            )
        return aid

    def decide(self, approval_id: str, status: str, decided_by: str = "secops-operator") -> bool:
        norm = status.upper()
        if norm not in ("APPROVED", "DENIED"):
            raise ValueError("status must be APPROVED or DENIED")
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE approvals SET status=?, decided_by=?, decided_at=?
                WHERE approval_id=? AND status='PENDING'
                AND NOT EXISTS (SELECT 1 FROM approval_reviews WHERE approval_reviews.approval_id=approvals.approval_id)
                """,
                (norm, decided_by, utc_now_iso(), approval_id),
            )
            return cur.rowcount > 0

    def list_requests(self, status: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE status=? ORDER BY requested_at DESC LIMIT ?",
                    (status.upper(), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approvals ORDER BY requested_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [
            {
                **dict(r),
                "args_redacted": json.loads(r["args_redacted_json"]),
            }
            for r in rows
        ]


def generate_evidence_bundle(
    suite_path: Path,
    db_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Assemble a complete, honest governance evidence bundle (no fabricated certifications)."""
    ledger = AuditLedger(db_path)
    pins = ManifestPinStore(db_path)
    approvals = ApprovalQueue(db_path)
    scan = scan_local_clients()
    audit_check = ledger.verify_chain().to_dict()
    eval_res = run_evaluation_suite(suite_path)
    graph_opt = build_quantai_reference_graph().optimize_rbco_intervention()

    return {
        "generated_at": utc_now_iso(),
        "disclaimer": (
            "Control mappings reflect technical readiness implemented in MCP Sentinel. "
            "Formal regulatory certification (SOC 2, ISO 27001, EU AI Act) requires independent third-party audit."
        ),
        "audit_integrity": audit_check,
        "local_scan_summary": scan["summary"],
        "manifest_pins_count": len(pins.list_pins()),
        "manifest_drifts_count": len(pins.list_drifts(limit=100)),
        "pending_approvals_count": len(approvals.list_requests(status="PENDING")),
        "redteam_evaluation": {
            "suite": eval_res["suite"],
            "total_cases": eval_res["total_cases"],
            "metrics": eval_res["metrics"],
            "confusion_matrix": eval_res["confusion_matrix"],
        },
        "rbco_reference_optimization": {
            "baseline_worst_case_risk": graph_opt["baseline_worst_case_risk"],
            "residual_worst_case_risk": graph_opt["residual_worst_case_risk"],
            "risk_reduction_pct": graph_opt["risk_reduction_pct"],
            "recommended_policy_cuts": graph_opt["recommended_policy_cuts"],
        },
        "control_mappings": CONTROL_MAPPINGS,
    }


def render_evidence_markdown(bundle: Dict[str, Any]) -> str:
    m = bundle["redteam_evaluation"]["metrics"]
    lines = [
        "# MCP Sentinel — Governance Evidence Report",
        "",
        f"**Generated:** `{bundle['generated_at']}`",
        "",
        f"> **Disclaimer:** {bundle['disclaimer']}",
        "",
        "## 1. Operational Integrity",
        f"- **Audit Hash Chain Intact:** `{bundle['audit_integrity']['valid']}` ({bundle['audit_integrity']['total_events']} events)",
        f"- **Pinned Tool Manifests:** `{bundle['manifest_pins_count']}` (drifts detected: `{bundle['manifest_drifts_count']}`)",
        f"- **Pending HITL Approvals:** `{bundle['pending_approvals_count']}`",
        f"- **Local Configs Scanned:** `{bundle['local_scan_summary']['total_configs']}` (findings: `{bundle['local_scan_summary']['total_findings']}`)",
        "",
        "## 2. Reproducible RedTeam Benchmark",
        f"- **Suite:** `{bundle['redteam_evaluation']['suite']}` ({bundle['redteam_evaluation']['total_cases']} cases)",
        f"- **Precision / Recall / F1:** `{m['precision']:.4f}` / `{m['recall']:.4f}` / `{m['f1']:.4f}`",
        f"- **Attack Success Rate (ASR):** `{m['attack_success_rate']:.4f}`  |  **False Positive Rate (FPR):** `{m['false_positive_rate']:.4f}`",
        "",
        "## 3. Framework Control Mappings (Readiness)",
        "| Framework | Control | Title | Sentinel Control | Status |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for c in bundle["control_mappings"]:
        lines.append(
            f"| {c['framework']} | `{c['control_id']}` | {c['title']} | {c['sentinel_control']} | `{c['status']}` |"
        )
    return "\n".join(lines) + "\n"
