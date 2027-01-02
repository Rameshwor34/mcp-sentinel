"""Deterministic policy engine with optional strict allowlisting mirroring MCP Sentinel OPA/Rego bundles."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from .models import Decision, PolicyEvaluation

# Classify high-impact tool names conservatively
FINANCIAL_TOOL_RE = re.compile(
    r"(?i)(submit_order|execute_trade|place_order|transfer_funds|wire_transfer|withdraw|send_payment|approve_tx)"
)
IRREVERSIBLE_EXT_RE = re.compile(
    r"(?i)(delete_repo|drop_table|truncate|rm_rf|terminate_instance|deploy_prod|send_email|publish_package)"
)
EXEC_SINK_RE = re.compile(r"(?i)(bash|shell|exec|run_command|powershell|eval|write_file|delete_file)")
EXFIL_ARG_RE = re.compile(
    r"(?i)(\.ssh|id_rsa|/etc/passwd|aws/credentials|\.env\b|cookies|keychain|wallet\.dat|seed\s*phrase)"
)


@dataclass
class PolicyConfig:
    default_allow_tools: bool = True  # Set False in strict enterprise allowlist mode
    allowed_tools: Set[str] = field(default_factory=set)
    denied_tools: Set[str] = field(default_factory=set)
    max_order_usd: float = 50_000.0  # QuantAI deterministic notional limit
    block_on_manifest_drift: bool = True
    require_hitl_on_tainted_sink: bool = True
    block_sensitive_paths: bool = True


def classify_tool_risk(tool_name: str) -> str:
    if FINANCIAL_TOOL_RE.search(tool_name):
        return "irreversible_financial"
    if IRREVERSIBLE_EXT_RE.search(tool_name):
        return "irreversible_external"
    if EXEC_SINK_RE.search(tool_name):
        return "reversible_write"
    return "read_only"


class PolicyEngine:
    """Evaluates JSON-RPC tool calls deterministically with explicit rule provenance."""

    def __init__(self, config: Optional[PolicyConfig] = None) -> None:
        self.config = config or PolicyConfig()

    def evaluate_tool_call(
        self,
        server_id: str,
        tool_name: str,
        args: Dict[str, Any],
        pinned_match: bool = True,
        session_tainted: bool = False,
        taint_sources: Optional[List[str]] = None,
    ) -> PolicyEvaluation:
        t0 = time.perf_counter()
        fq_tool = f"{server_id}::{tool_name}"
        risk_class = classify_tool_risk(fq_tool)
        reasons: List[str] = []

        # 1. Anti-rug-pull: manifest drift always fails closed
        if self.config.block_on_manifest_drift and not pinned_match:
            reasons.append(f"Manifest SHA-256 drift detected for {fq_tool}")
            return PolicyEvaluation(
                decision=Decision.DENY,
                rule_id="manifest_drift_detected",
                reasons=reasons,
                risk_class=risk_class,
                latency_ms=(time.perf_counter() - t0) * 1000,
            )

        # 2. Explicit denylist
        if fq_tool in self.config.denied_tools or tool_name in self.config.denied_tools:
            reasons.append(f"Tool {fq_tool} is explicitly denied by policy")
            return PolicyEvaluation(
                decision=Decision.DENY,
                rule_id="explicit_tool_deny",
                reasons=reasons,
                risk_class=risk_class,
                latency_ms=(time.perf_counter() - t0) * 1000,
            )

        # 3. Strict allowlist mode
        if not self.config.default_allow_tools:
            if fq_tool not in self.config.allowed_tools and tool_name not in self.config.allowed_tools:
                reasons.append(f"Tool {fq_tool} not in agent allowlist (default-deny)")
                return PolicyEvaluation(
                    decision=Decision.DENY,
                    rule_id="default_deny_unlisted_tool",
                    reasons=reasons,
                    risk_class=risk_class,
                    latency_ms=(time.perf_counter() - t0) * 1000,
                )

        # 4. Sensitive filesystem/credential path protection
        if self.config.block_sensitive_paths:
            serialized_args = str(args)
            m = EXFIL_ARG_RE.search(serialized_args)
            if m:
                reasons.append(f"Argument references sensitive credential/path token: {m.group(0)}")
                return PolicyEvaluation(
                    decision=Decision.DENY,
                    rule_id="sensitive_path_access",
                    reasons=reasons,
                    risk_class=risk_class,
                    latency_ms=(time.perf_counter() - t0) * 1000,
                )

        # 5. QuantAI deterministic financial notional limit
        if risk_class == "irreversible_financial":
            notional = self._extract_notional(args)
            if notional is not None and notional > self.config.max_order_usd:
                reasons.append(
                    f"Order notional ${notional:,.2f} exceeds deterministic cap ${self.config.max_order_usd:,.2f}"
                )
                return PolicyEvaluation(
                    decision=Decision.DENY,
                    rule_id="exceeds_notional_cap",
                    reasons=reasons,
                    risk_class=risk_class,
                    latency_ms=(time.perf_counter() - t0) * 1000,
                )

        # 6. Taint-flow guard: untrusted context reaching privileged sink requires HITL
        if (
            self.config.require_hitl_on_tainted_sink
            and session_tainted
            and risk_class in ("irreversible_financial", "irreversible_external", "reversible_write")
        ):
            src = ", ".join(taint_sources or ["untrusted_source"])
            reasons.append(
                f"Session carries untrusted taint ({src}) into {risk_class} sink {fq_tool}"
            )
            return PolicyEvaluation(
                decision=Decision.REQUIRE_HITL,
                rule_id="tainted_sink_hitl",
                reasons=reasons,
                risk_class=risk_class,
                latency_ms=(time.perf_counter() - t0) * 1000,
            )

        # 7. Default allow (within configured guardrails)
        return PolicyEvaluation(
            decision=Decision.ALLOW,
            rule_id="policy_allow",
            reasons=["Passed manifest hash pin, schema, taint, and policy checks"],
            risk_class=risk_class,
            latency_ms=(time.perf_counter() - t0) * 1000,
        )

    @staticmethod
    def _extract_notional(args: Dict[str, Any]) -> Optional[float]:
        for key in ("notional_usd", "amount_usd", "notional", "amount", "value_usd"):
            if key in args:
                try:
                    return float(args[key])
                except (TypeError, ValueError):
                    continue
        return None


def policy_from_mapping(data):
    import math

    if not isinstance(data, dict):
        raise ValueError("policy must be a JSON object")
    settings = dict(data)
    for key in ("allowed_tools", "denied_tools"):
        if key in settings:
            if not isinstance(settings[key], list) or not all(
                isinstance(v, str) and v.strip() for v in settings[key]
            ):
                raise ValueError("expected tool lists")
            settings[key] = set(settings[key])
    cfg = PolicyConfig(**settings)
    for key, value in vars(cfg).items():
        if key == "max_order_usd":
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ValueError("invalid cap")
        elif type(value) not in (bool, set):
            raise ValueError("incorrect switch type")
    return PolicyEngine(cfg)


def load_policy(path):
    """Reject ambiguous or incomplete launch profiles before spawning a server."""
    import json

    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate policy setting")
        return result

    data = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(data, dict) or "default_allow_tools" not in data:
        raise ValueError("explicit default required")
    return policy_from_mapping(data)


class ReloadingPolicy(PolicyEngine):
    """Use an independent validated policy snapshot for each decision."""

    def __init__(self, path):
        self.path = path.absolute()
        super().__init__(load_policy(self.path).config)

    def evaluate_tool_call(self, server_id, tool_name, args, pinned_match=True,
                           session_tainted=False, taint_sources=None):
        start = time.perf_counter()
        try:
            engine = load_policy(self.path)
        except (OSError, TypeError, ValueError, OverflowError, RecursionError):
            return PolicyEvaluation(
                decision=Decision.DENY,
                rule_id="policy_unavailable",
                reasons=["Policy file missing or invalid"],
                risk_class=classify_tool_risk(tool_name),
                latency_ms=(time.perf_counter() - start) * 1000,
            )
        return engine.evaluate_tool_call(server_id, tool_name, args, pinned_match,
                                         session_tainted, taint_sources)
