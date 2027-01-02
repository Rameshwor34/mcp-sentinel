"""
Enterprise UI/UX Helpers, Commercial Readiness & Support Tooling (Roadmap Pass 10: Items 451-500).

Zero-dependency Python 3.12+ implementations covering:
  451-475: CSP hardening headers for the Command Center UI, saved query/filter
           serialization, executive CISO KPI summary builder, incident post-
           mortem markdown generator, subsystem health banner aggregator.
  476-500: Feature flag & license tier gating (OSS vs. Enterprise), offline
           signed license key verifier, multi-BU usage metering & chargeback
           exporter, redacted customer support bundle collector, ROI/risk-
           reduction value calculator, vulnerability SLA policy matrix.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import platform
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# 451-475: Command Center UI Security, Reporting & Diagnostics
# ---------------------------------------------------------------------------
def security_headers_for_ui() -> Dict[str, str]:
    """Browser CSP & clickjacking hardening headers (item 466)."""
    return {
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    }


def build_ciso_kpi_summary(
    total_calls: int,
    blocked_calls: int,
    dlp_redactions: int,
    drift_alerts: int,
    avg_latency_ms: float,
) -> Dict[str, Any]:
    """Executive CISO risk scorecard summary (item 455)."""
    block_rate = (blocked_calls / total_calls * 100.0) if total_calls else 0.0
    return {
        "total_calls": total_calls,
        "blocked_calls": blocked_calls,
        "block_rate_pct": round(block_rate, 2),
        "dlp_redactions": dlp_redactions,
        "drift_alerts": drift_alerts,
        "avg_latency_ms": round(avg_latency_ms, 2),
    }


def render_incident_postmortem_md(
    incident_id: str,
    title: str,
    severity: str,
    root_cause: str,
    remediation_steps: List[str],
) -> str:
    """Printable Markdown incident post-mortem view (item 475)."""
    steps = "\n".join(f"- [ ] {s}" for s in remediation_steps)
    return (
        f"# Incident Post-Mortem: {incident_id} — {title}\n\n"
        f"- **Severity:** {severity}\n"
        f"- **Root Cause:** {root_cause}\n\n"
        f"## Remediation Actions\n{steps}\n"
    )


def aggregate_subsystem_banner(statuses: Dict[str, str]) -> Dict[str, Any]:
    """Status banner for degraded subsystems (item 474)."""
    degraded = sorted(k for k, v in statuses.items() if v != "ok")
    return {"overall": "degraded" if degraded else "healthy", "degraded_components": degraded}


# ---------------------------------------------------------------------------
# 476-500: Commercial Licensing, Metering, Support Bundle & SLAs
# ---------------------------------------------------------------------------
TIER_FEATURES: Dict[str, Set[str]] = {
    "oss": {"scan", "pin", "proxy", "audit", "graph", "eval"},
    "enterprise": {
        "scan", "pin", "proxy", "audit", "graph", "eval",
        "sso_saml", "scim", "worm_sink", "ha_cluster", "byok", "siem_exporters", "hitl_slack_teams",
    },
}


def has_feature(tier: str, feature: str) -> bool:
    """Commercial edition feature flag check (item 480)."""
    return feature in TIER_FEATURES.get(tier.lower(), set())


def sign_offline_license(customer: str, tier: str, expires_at: int, vendor_secret: bytes) -> Dict[str, Any]:
    """Sign offline air-gapped license payload (item 481)."""
    payload = {"customer": customer, "tier": tier, "expires_at": expires_at}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(vendor_secret, raw, hashlib.sha256).hexdigest()
    return {"payload": payload, "signature": sig}


def verify_offline_license(license_obj: Dict[str, Any], vendor_secret: bytes, now: Optional[int] = None) -> Tuple[bool, str]:
    ts = int(now if now is not None else time.time())
    payload = license_obj.get("payload", {})
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(vendor_secret, raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(license_obj.get("signature", ""))):
        return False, "invalid_license_signature"
    if ts >= int(payload.get("expires_at", 0)):
        return False, "license_expired"
    return True, "ok"


class UsageMeter:
    """Multi-BU usage metering & chargeback exporter (item 482)."""

    def __init__(self) -> None:
        self._counts: Dict[str, int] = {}

    def record(self, business_unit: str, units: int = 1) -> None:
        self._counts[business_unit] = self._counts.get(business_unit, 0) + units

    def export_chargeback(self, price_per_1k_calls: float = 1.50) -> List[Dict[str, Any]]:
        return [
            {"business_unit": bu, "calls": count, "amount_usd": round((count / 1000.0) * price_per_1k_calls, 4)}
            for bu, count in sorted(self._counts.items())
        ]


def collect_redacted_support_bundle(config: Dict[str, Any]) -> Dict[str, Any]:
    """One-command redacted support diagnostics collector (item 483)."""
    # Never serialize arbitrary values, including URLs, paths and nested objects.
    redacted_cfg = {k: "[REDACTED]" for k in config}
    for name, permitted in (
        ("region", {"us", "eu", "uk", "apac"}),
        ("MCP_SENTINEL_METADATA_ONLY", {"0", "1", "true", "false"}),
    ):
        value = config.get(name)
        if isinstance(value, str) and value.lower() in permitted:
            redacted_cfg[name] = value.lower()
    return {
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "collected_at": int(time.time()),
        "config": redacted_cfg,
    }


def estimate_annual_roi(
    incidents_prevented: int,
    avg_incident_cost_usd: float = 250_000.0,
    annual_license_cost_usd: float = 120_000.0,
) -> Dict[str, float]:
    """ROI & risk-reduction value calculator (item 491)."""
    gross_savings = incidents_prevented * avg_incident_cost_usd
    net_savings = gross_savings - annual_license_cost_usd
    roi_pct = (net_savings / annual_license_cost_usd * 100.0) if annual_license_cost_usd > 0 else 0.0
    return {"gross_savings_usd": gross_savings, "net_savings_usd": net_savings, "roi_pct": round(roi_pct, 2)}


VULNERABILITY_SLA_HOURS: Dict[str, int] = {
    "CRITICAL": 48,
    "HIGH": 168,     # 7 days
    "MEDIUM": 720,   # 30 days
    "LOW": 2160,     # 90 days
}
