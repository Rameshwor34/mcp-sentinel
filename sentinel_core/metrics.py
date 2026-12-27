"""Zero-dependency Prometheus text-exposition formatter for MCP Sentinel telemetry."""

from __future__ import annotations

from typing import Any, Dict, List


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((pct / 100.0) * (len(s) - 1)))))
    return s[idx]


def format_prometheus_metrics(events: List[Dict[str, Any]], pins_count: int = 0) -> str:
    """Render Prometheus exposition format (v0.0.4) from recorded security events."""
    decisions: Dict[str, int] = {"ALLOW": 0, "DENY": 0, "REQUIRE_HITL": 0}
    redactions_total = 0
    drift_blocks = 0
    latencies: List[float] = []

    for e in events:
        d = str(e.get("decision", "ALLOW"))
        decisions[d] = decisions.get(d, 0) + 1
        redactions_total += int(e.get("redacted_count", 0))
        if not bool(e.get("pinned_match", True)):
            drift_blocks += 1
        latencies.append(float(e.get("gateway_latency_ms", 0.0)))

    lines = [
        "# HELP mcp_sentinel_decisions_total Total gateway policy decisions by outcome.",
        "# TYPE mcp_sentinel_decisions_total counter",
        f'mcp_sentinel_decisions_total{{decision="ALLOW"}} {decisions.get("ALLOW", 0)}',
        f'mcp_sentinel_decisions_total{{decision="DENY"}} {decisions.get("DENY", 0)}',
        f'mcp_sentinel_decisions_total{{decision="REQUIRE_HITL"}} {decisions.get("REQUIRE_HITL", 0)}',
        "# HELP mcp_sentinel_dlp_redactions_total Total secret/PII items redacted inline.",
        "# TYPE mcp_sentinel_dlp_redactions_total counter",
        f"mcp_sentinel_dlp_redactions_total {redactions_total}",
        "# HELP mcp_sentinel_manifest_drift_blocks_total Total calls blocked due to manifest SHA-256 drift.",
        "# TYPE mcp_sentinel_manifest_drift_blocks_total counter",
        f"mcp_sentinel_manifest_drift_blocks_total {drift_blocks}",
        "# HELP mcp_sentinel_pinned_tools Gauge of pinned SHA-256 tool manifests.",
        "# TYPE mcp_sentinel_pinned_tools gauge",
        f"mcp_sentinel_pinned_tools {pins_count}",
        "# HELP mcp_sentinel_gateway_latency_ms Gateway evaluation latency percentiles (ms).",
        "# TYPE mcp_sentinel_gateway_latency_ms gauge",
        f'mcp_sentinel_gateway_latency_ms{{quantile="0.5"}} {_percentile(latencies, 50):.4f}',
        f'mcp_sentinel_gateway_latency_ms{{quantile="0.95"}} {_percentile(latencies, 95):.4f}',
        f'mcp_sentinel_gateway_latency_ms{{quantile="0.99"}} {_percentile(latencies, 99):.4f}',
        "",
    ]
    return "\n".join(lines)
