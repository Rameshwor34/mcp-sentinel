"""
Zero-dependency OpenTelemetry (OTLP/JSON) span exporter for MCP Sentinel events.

Converts `SecurityEvent` records into OTLP-compatible span dictionaries ready
for Grafana Tempo, Datadog, Honeycomb, Jaeger, or local NDJSON audit pipelines.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List

from .models import SecurityEvent


def event_to_otel_span(event: SecurityEvent | Dict[str, Any]) -> Dict[str, Any]:
    """Map a SecurityEvent (dataclass or dict) to an OTLP/JSON span representation."""
    d = event.to_dict() if hasattr(event, "to_dict") else dict(event)
    now_ns = int(time.time() * 1e9)
    dur_ns = int(float(d.get("gateway_latency_ms", 0.0)) * 1e6)
    decision = str(d.get("decision", "ALLOW"))
    status_code = 1 if decision == "ALLOW" else 2  # 1=OK, 2=ERROR/DENIED

    return {
        "traceId": str(d.get("trace_id", "")).replace("tr_", "").ljust(32, "0")[:32],
        "spanId": str(d.get("event_id", "")).replace("evt_", "").ljust(16, "0")[:16],
        "name": f"mcp.{d.get('method', 'tools/call')}:{d.get('tool_name', '')}",
        "kind": 3,  # SPAN_KIND_CLIENT
        "startTimeUnixNano": str(now_ns - dur_ns),
        "endTimeUnixNano": str(now_ns),
        "status": {"code": status_code, "message": str(d.get("rule_id", ""))},
        "attributes": [
            {"key": "mcp.agent_id", "value": {"stringValue": str(d.get("agent_id", ""))}},
            {"key": "mcp.server_id", "value": {"stringValue": str(d.get("server_id", ""))}},
            {"key": "mcp.tool_name", "value": {"stringValue": str(d.get("tool_name", ""))}},
            {"key": "sentinel.decision", "value": {"stringValue": decision}},
            {"key": "sentinel.rule_id", "value": {"stringValue": str(d.get("rule_id", ""))}},
            {"key": "sentinel.pinned_match", "value": {"boolValue": bool(d.get("pinned_match", True))}},
            {"key": "sentinel.redacted_count", "value": {"intValue": str(int(d.get("redacted_count", 0)))}},
            {"key": "sentinel.event_hash", "value": {"stringValue": str(d.get("event_hash", ""))}},
        ],
    }


def export_events_otlp_json(events: List[Dict[str, Any]], out_path: Path | None = None) -> Dict[str, Any]:
    """Wrap spans in an OTLP ResourceSpans payload and optionally write to disk."""
    spans = [event_to_otel_span(e) for e in events]
    payload: Dict[str, Any] = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "mcp-sentinel-gateway"}},
                        {"key": "service.version", "value": {"stringValue": "0.1.0"}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "mcp_sentinel.otel", "version": "0.1.0"},
                        "spans": spans,
                    }
                ],
            }
        ]
    }
    if out_path is not None:
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload
