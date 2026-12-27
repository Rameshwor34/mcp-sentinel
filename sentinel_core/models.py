"""Canonical data models for MCP Sentinel."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_HITL = "REQUIRE_HITL"


@dataclass
class ServerConfig:
    server_id: str
    source_client: str  # claude_desktop | claude_code | cursor | vscode | custom
    config_path: str
    transport: str  # stdio | http | sse
    command: Optional[str] = None
    args: List[str] = field(default_factory=list)
    url: Optional[str] = None
    env: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        # Never leak raw secret values in serialized summaries
        d["env"] = {k: "***REDACTED***" for k in self.env}
        return d


@dataclass
class ToolManifest:
    server_id: str
    name: str
    description: str = ""
    input_schema: Dict[str, Any] = field(default_factory=dict)
    sha256: str = ""
    risk_class: str = "read_only"  # read_only | reversible_write | irreversible_external | irreversible_financial

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    rule_id: str
    category: str  # tool_poisoning | rug_pull | shadowing | secret_exposure | excessive_permission | indirect_injection
    severity: Severity
    confidence: float  # 0.0 - 1.0 calibrated rule confidence (not arbitrary 0-100 grade)
    server_id: str
    asset: str
    summary: str
    evidence: str
    remediation: str
    cwe_or_owasp: str = "OWASP-LLM01"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class PolicyEvaluation:
    decision: Decision
    rule_id: str
    reasons: List[str] = field(default_factory=list)
    risk_class: str = "read_only"
    latency_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["decision"] = self.decision.value
        return d


@dataclass
class SecurityEvent:
    event_id: str
    trace_id: str
    ts: str
    agent_id: str
    server_id: str
    tool_name: str
    method: str
    decision: Decision
    rule_id: str
    reasons: List[str]
    manifest_sha256: str
    pinned_match: bool
    session_taint: List[str]
    redacted_count: int
    args_redacted: Dict[str, Any]
    gateway_latency_ms: float
    prev_hash: str = ""
    event_hash: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["decision"] = self.decision.value
        return d


@dataclass
class AuditVerification:
    valid: bool
    total_events: int
    broken_at_index: Optional[int] = None
    expected_hash: Optional[str] = None
    actual_hash: Optional[str] = None
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
