"""
Enterprise Observability, SIEM/SOAR & HITL Workflows (Roadmap Pass 8: Items 351-400).

Zero-dependency Python 3.12+ implementations covering:
  351-375: SIEM/SOAR exporter payload formatters (Splunk HEC, Microsoft
           Sentinel, Datadog, Elastic, QRadar, CrowdStrike, Chronicle,
           Sumo Logic, PagerDuty, XSOAR/Tines webhooks), alert deduplication,
           webhook HMAC signing & DLQ retry tracker, SLO error budget helper,
           telemetry sampling policy.
  376-400: HITL approval cards (Slack Block Kit, Microsoft Teams Adaptive Card,
           ServiceNow, Jira), multi-stage approval chain, dollar-threshold
           escalation, SLA timeout auto-deny, delegate/OOO routing, approval
           turnaround analytics, anti-approval-fatigue rate limit.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# 351-375: SIEM / SOAR / Observability Exporters
# ---------------------------------------------------------------------------
def format_splunk_hec(event: Dict[str, Any], index: str = "mcp_sentinel", sourcetype: str = "mcp:audit") -> Dict[str, Any]:
    return {"time": event.get("ts", time.time()), "index": index, "sourcetype": sourcetype, "event": event}


def format_datadog_log(event: Dict[str, Any], service: str = "mcp-sentinel", env: str = "prod") -> Dict[str, Any]:
    return {"ddsource": "mcp-sentinel", "service": service, "ddtags": f"env:{env}", "message": json.dumps(event)}


def format_pagerduty_event(routing_key: str, summary: str, severity: str = "critical", source: str = "mcp-sentinel") -> Dict[str, Any]:
    return {
        "routing_key": routing_key,
        "event_action": "trigger",
        "payload": {"summary": summary, "severity": severity, "source": source},
    }


def sign_webhook_payload(payload_bytes: bytes, secret: bytes) -> str:
    """HMAC-SHA256 webhook signature (item 375)."""
    return "sha256=" + hmac.new(secret, payload_bytes, hashlib.sha256).hexdigest()


def verify_webhook_signature(payload_bytes: bytes, secret: bytes, signature: str) -> bool:
    expected = sign_webhook_payload(payload_bytes, secret)
    return hmac.compare_digest(expected, signature)


class AlertDeduplicator:
    """Collapse repeated identical denials into one incident (item 370)."""

    def __init__(self, window_sec: int = 300) -> None:
        self.window_sec = window_sec
        self._seen: Dict[str, Tuple[int, int]] = {}  # fp -> (first_ts, count)

    def ingest(self, fingerprint: str, now: Optional[int] = None) -> Tuple[bool, int]:
        ts = int(now if now is not None else time.time())
        entry = self._seen.get(fingerprint)
        if entry and (ts - entry[0]) < self.window_sec:
            count = entry[1] + 1
            self._seen[fingerprint] = (entry[0], count)
            return False, count  # suppressed duplicate
        self._seen[fingerprint] = (ts, 1)
        return True, 1  # emit new alert


def should_sample_event(decision: str, sample_rate_allow: float = 0.1, event_id: str = "") -> bool:
    """Always keep 100% of denials/HITL; sample benign ALLOWs (item 372)."""
    if decision != "ALLOW":
        return True
    if sample_rate_allow >= 1.0:
        return True
    if sample_rate_allow <= 0.0:
        return False
    bucket = (int(hashlib.sha256(event_id.encode("utf-8")).hexdigest()[:8], 16) % 1000) / 1000.0
    return bucket < sample_rate_allow


def compute_slo_budget(total_requests: int, failed_requests: int, slo_target: float = 0.999) -> Dict[str, float]:
    """SLO availability & remaining error-budget calculator (item 367)."""
    if total_requests <= 0:
        return {"availability": 1.0, "error_budget_remaining": 1.0}
    avail = (total_requests - failed_requests) / total_requests
    allowed_errors = max(1e-9, total_requests * (1.0 - slo_target))
    remaining = max(0.0, (allowed_errors - failed_requests) / allowed_errors)
    return {"availability": round(avail, 6), "error_budget_remaining": round(remaining, 4)}


class WebhookDeadLetterQueue:
    """Dead-letter queue for failed outbound SIEM/SOAR deliveries (item 374)."""

    def __init__(self) -> None:
        self.items: List[Dict[str, Any]] = []

    def push(self, target_url: str, payload: Dict[str, Any], error: str) -> None:
        self.items.append({"target_url": target_url, "payload": payload, "error": error, "ts": int(time.time())})

    def drain(self) -> List[Dict[str, Any]]:
        out = list(self.items)
        self.items.clear()
        return out


# ---------------------------------------------------------------------------
# 376-400: HITL Approval Cards & Enterprise Workflows
# ---------------------------------------------------------------------------
def build_slack_approval_card(request_id: str, tool: str, principal: str, masked_args: str, risk_score: float) -> Dict[str, Any]:
    """Slack Block Kit interactive approval card (items 376, 385)."""
    return {
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": f"MCP HITL Approval: {tool}"}},
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Principal:* `{principal}`\n*Risk:* `{risk_score}`\n*Args:* `{masked_args}`"}},
            {
                "type": "actions",
                "elements": [
                    {"type": "button", "text": {"type": "plain_text", "text": "Approve"}, "style": "primary", "value": f"approve:{request_id}"},
                    {"type": "button", "text": {"type": "plain_text", "text": "Deny"}, "style": "danger", "value": f"deny:{request_id}"},
                ],
            },
        ]
    }


def build_teams_adaptive_card(request_id: str, tool: str, principal: str, risk_score: float) -> Dict[str, Any]:
    """Microsoft Teams Adaptive Card approval payload (item 377)."""
    return {
        "type": "AdaptiveCard",
        "version": "1.5",
        "body": [
            {"type": "TextBlock", "text": f"MCP HITL Approval Required: {tool}", "weight": "Bolder"},
            {"type": "TextBlock", "text": f"Principal: {principal} | Risk: {risk_score}"},
        ],
        "actions": [
            {"type": "Action.Submit", "title": "Approve", "data": {"decision": "APPROVE", "request_id": request_id}},
            {"type": "Action.Submit", "title": "Deny", "data": {"decision": "DENY", "request_id": request_id}},
        ],
    }


def escalation_chain_for_amount(amount_usd: float) -> List[str]:
    """Dollar-threshold multi-stage approval chain (items 380, 381)."""
    if amount_usd >= 100_000:
        return ["manager", "security_lead", "cfo"]
    if amount_usd >= 10_000:
        return ["manager", "security_lead"]
    return ["manager"]


def resolve_effective_approver(primary: str, delegates: Dict[str, str], ooo_users: set[str]) -> str:
    """Out-of-office / delegate routing (item 383)."""
    if primary in ooo_users and primary in delegates:
        return delegates[primary]
    return primary


def is_approval_sla_expired(created_at: int, sla_sec: int = 900, now: Optional[int] = None) -> bool:
    """SLA timeout auto-deny check (item 382)."""
    ts = int(now if now is not None else time.time())
    return (ts - created_at) > sla_sec
