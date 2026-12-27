"""Tests for RBCO policy compiler, SSRF/egress guard, replay engine & Prometheus metrics."""

from pathlib import Path

from sentinel_core.audit import AuditLedger
from sentinel_core.egress import check_egress_policy
from sentinel_core.gateway import SentinelGatewayProcessor
from sentinel_core.graph import build_quantai_reference_graph
from sentinel_core.metrics import format_prometheus_metrics
from sentinel_core.pinning import ManifestPinStore
from sentinel_core.policy import PolicyConfig, PolicyEngine
from sentinel_core.policy_compiler import compile_rbco_to_denied_tools, compile_rbco_to_rego
from sentinel_core.replay import replay_events_under_policy


def test_rbco_policy_compiler_generates_rego(tmp_path: Path) -> None:
    opt = build_quantai_reference_graph().optimize_rbco_intervention()
    out_file = tmp_path / "compiled_rbco.rego"
    rego = compile_rbco_to_rego(opt, mode="require_hitl", out_path=out_file)
    assert out_file.exists()
    assert "package mcp.sentinel.compiled.rbco" in rego
    assert "require_hitl contains" in rego
    assert len(compile_rbco_to_denied_tools(opt)) >= 1


def test_egress_ssrf_guard_blocks_metadata_and_private_ips(tmp_path: Path) -> None:
    ok_meta, errs_meta = check_egress_policy({"url": "http://169.254.169.254/latest/meta-data/"})
    assert ok_meta is False and any("metadata" in e.lower() for e in errs_meta)

    ok_priv, _ = check_egress_policy({"url": "http://10.0.0.5/internal"})
    assert ok_priv is False

    ok_pub, _ = check_egress_policy(
        {"url": "https://api.github.com/repos"},
        allowed_domains={"github.com"},
        require_https=True,
    )
    assert ok_pub is True

    # End-to-end gateway block on SSRF URL
    db = tmp_path / "ssrf.db"
    gw = SentinelGatewayProcessor("web-fetch", audit=AuditLedger(db), pin_store=ManifestPinStore(db))
    fwd, err = gw.process_client_message(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "fetch", "arguments": {"url": "http://169.254.169.254/iam/"}},
        }
    )
    assert fwd is None and err is not None
    assert "egress_ssrf_blocked" in err["error"]["message"]


def test_replay_engine_and_prometheus_metrics() -> None:
    events = [
        {
            "event_id": "e1",
            "method": "tools/call",
            "server_id": "broker",
            "tool_name": "submit_order",
            "decision": "ALLOW",
            "args_redacted": {"symbol": "AAPL", "notional_usd": 40000},
            "pinned_match": True,
            "session_taint": [],
            "redacted_count": 0,
            "gateway_latency_ms": 2.4,
        },
        {
            "event_id": "e2",
            "method": "tools/call",
            "server_id": "docs",
            "tool_name": "get_page",
            "decision": "ALLOW",
            "args_redacted": {"slug": "intro"},
            "pinned_match": True,
            "session_taint": [],
            "redacted_count": 1,
            "gateway_latency_ms": 1.1,
        },
    ]
    strict = PolicyEngine(PolicyConfig(max_order_usd=10_000.0))
    diff = replay_events_under_policy(events, strict)
    assert diff["total_replayed"] == 2
    assert diff["newly_blocked"] == 1
    assert diff["diffs"][0]["new_rule_id"] == "exceeds_notional_cap"

    prom = format_prometheus_metrics(events, pins_count=4)
    assert 'mcp_sentinel_decisions_total{decision="ALLOW"} 2' in prom
    assert "mcp_sentinel_dlp_redactions_total 1" in prom
    assert "mcp_sentinel_pinned_tools 4" in prom
    assert 'mcp_sentinel_gateway_latency_ms{quantile="0.99"}' in prom
