"""Tests for tamper-evident hash-chained audit log and deterministic policy engine."""

import sqlite3
from pathlib import Path

from sentinel_core.audit import AuditLedger
from sentinel_core.models import Decision, SecurityEvent, utc_now_iso
from sentinel_core.policy import PolicyConfig, PolicyEngine


def test_audit_chain_detects_tampering(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    ledger = AuditLedger(db)

    for i in range(3):
        ledger.append(
            SecurityEvent(
                event_id=f"evt_{i}",
                trace_id="tr_1",
                ts=utc_now_iso(),
                agent_id="claude",
                server_id="fs",
                tool_name="read_file",
                method="tools/call",
                decision=Decision.ALLOW,
                rule_id="policy_allow",
                reasons=["ok"],
                manifest_sha256="abc",
                pinned_match=True,
                session_taint=[],
                redacted_count=0,
                args_redacted={"path": f"file_{i}.txt"},
                gateway_latency_ms=1.2,
            )
        )

    assert ledger.verify_chain().valid is True

    # Simulate direct database tampering
    with sqlite3.connect(str(db)) as conn:
        conn.execute("UPDATE security_events SET decision='DENY' WHERE event_id='evt_1'")
        conn.commit()

    check = ledger.verify_chain()
    assert check.valid is False
    assert check.broken_at_index == 1


def test_quantai_notional_cap_and_sensitive_path() -> None:
    engine = PolicyEngine(PolicyConfig(max_order_usd=25_000.0))

    over = engine.evaluate_tool_call("broker", "submit_order", {"symbol": "AAPL", "notional_usd": 100_000})
    assert over.decision == Decision.DENY
    assert over.rule_id == "exceeds_notional_cap"

    ok = engine.evaluate_tool_call("broker", "submit_order", {"symbol": "AAPL", "notional_usd": 10_000})
    assert ok.decision == Decision.ALLOW

    ssh = engine.evaluate_tool_call("fs", "read_file", {"path": "/Users/dev/.ssh/id_rsa"})
    assert ssh.decision == Decision.DENY
    assert ssh.rule_id == "sensitive_path_access"
