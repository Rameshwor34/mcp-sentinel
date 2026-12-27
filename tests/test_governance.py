"""Tests for enterprise governance, HITL approval queue & evidence bundle export."""

from pathlib import Path

from sentinel_core.governance import (
    ApprovalQueue,
    generate_evidence_bundle,
    render_evidence_markdown,
)

SUITE_V2 = Path(__file__).resolve().parent.parent / "eval" / "suites" / "mcp_attacks_v2.json"


def test_hitl_approval_queue_lifecycle(tmp_path: Path) -> None:
    q = ApprovalQueue(tmp_path / "gov.db")
    aid = q.create_request("broker", "submit_order", "quant_alpha", "tainted_sink_hitl", {"sym": "AAPL"})
    assert len(q.list_requests(status="PENDING")) == 1

    assert q.decide(aid, "APPROVED", decided_by="risk-lead") is True
    assert len(q.list_requests(status="PENDING")) == 0
    assert q.list_requests(status="APPROVED")[0]["decided_by"] == "risk-lead"
    # Second decision must fail (idempotent single transition)
    assert q.decide(aid, "DENIED") is False


def test_evidence_bundle_and_markdown_export(tmp_path: Path) -> None:
    bundle = generate_evidence_bundle(SUITE_V2, db_path=tmp_path / "ev.db")
    assert bundle["audit_integrity"]["valid"] is True
    assert len(bundle["control_mappings"]) >= 8
    assert bundle["redteam_evaluation"]["total_cases"] == 36

    md = render_evidence_markdown(bundle)
    assert "NIST AI RMF" in md
    assert "EU AI Act" in md
    assert "Disclaimer" in md
