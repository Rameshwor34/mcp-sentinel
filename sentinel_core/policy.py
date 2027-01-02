"""Deterministic policy engine with optional strict allowlisting mirroring MCP Sentinel OPA/Rego bundles."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from .enterprise_protocol import check_elicitation_prompt, check_resource_uri_access
from .models import Decision, PolicyEvaluation
from .tool_controls import check_controls, validate_controls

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
    allowed_resource_prefixes: List[str] = field(default_factory=list)  # empty = no restriction
    allowed_root_uris: Optional[List[str]] = None
    allow_server_sampling: bool = True
    max_sampling_tokens: int = 4096
    block_sensitive_elicitation: bool = True
    emergency_read_only: bool = False
    tool_controls: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if type(self.emergency_read_only) is not bool:
            raise ValueError("Expected boolean emergency_read_only")
        self.tool_controls = validate_controls(self.tool_controls)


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
        observed_hash: str = "",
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

        risk_class, rule, reason = check_controls(
            self.config, server_id, tool_name, args, risk_class, pinned_match, observed_hash
        )
        if rule:
            return PolicyEvaluation(
                decision=Decision.DENY, rule_id=rule, reasons=[reason],
                risk_class=risk_class, latency_ms=(time.perf_counter() - t0) * 1000,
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

    def filter_roots(self, roots):
        """None means no filter. An explicit empty list withholds every root."""
        allowed = self.config.allowed_root_uris
        if allowed is None:
            return None
        if not isinstance(roots, list):
            return []
        return [{"uri":root["uri"]} for root in roots
                if isinstance(root,dict) and root.get("uri") in allowed]

    def evaluate_resource_read(self, uri: str) -> PolicyEvaluation:
        """Apply the optional resources/read URI allowlist. Empty list allows any URI."""
        t0 = time.perf_counter()
        prefixes = self.config.allowed_resource_prefixes
        if prefixes:
            ok, reason = check_resource_uri_access(uri, prefixes)
            if not ok:
                return PolicyEvaluation(
                    decision=Decision.DENY,
                    rule_id="resource_uri_blocked",
                    reasons=[f"Resource URI denied ({reason}): {uri[:200]}"],
                    risk_class="read_only",
                    latency_ms=(time.perf_counter() - t0) * 1000,
                )
        return PolicyEvaluation(
            decision=Decision.ALLOW,
            rule_id="resource_allowed",
            reasons=["Resource URI passed policy checks"],
            risk_class="read_only",
            latency_ms=(time.perf_counter() - t0) * 1000,
        )

    def evaluate_sampling_request(self, server_id: str, params: Any) -> PolicyEvaluation:
        """Govern server-initiated sampling/createMessage requests."""
        t0 = time.perf_counter()
        if not self.config.allow_server_sampling:
            return PolicyEvaluation(
                decision=Decision.DENY,
                rule_id="server_sampling_blocked",
                reasons=[f"Server {server_id} attempted sampling/createMessage while disabled by policy"],
                risk_class="external_sampling",
                latency_ms=(time.perf_counter() - t0) * 1000,
            )
        max_tokens = params.get("maxTokens") if isinstance(params, dict) else None
        if type(max_tokens) is not int or not 0 < max_tokens <= self.config.max_sampling_tokens:
            return PolicyEvaluation(
                decision=Decision.DENY,
                rule_id="sampling_max_tokens_exceeded",
                reasons=["Sampling requires a positive integer token count within the policy cap"],
                risk_class="external_sampling",
                latency_ms=(time.perf_counter() - t0) * 1000,
            )
        return PolicyEvaluation(
            decision=Decision.ALLOW,
            rule_id="sampling_allowed",
            reasons=["Sampling request within policy limits"],
            risk_class="external_sampling",
            latency_ms=(time.perf_counter() - t0) * 1000,
        )

    def evaluate_elicitation(self, message: str) -> PolicyEvaluation:
        """Block elicitation prompts that ask the user for secrets."""
        t0 = time.perf_counter()
        if self.config.block_sensitive_elicitation:
            ok, reason = check_elicitation_prompt(message)
            if not ok:
                return PolicyEvaluation(
                    decision=Decision.DENY,
                    rule_id="elicitation_sensitive_request",
                    reasons=[f"Elicitation blocked ({reason})"],
                    risk_class="reversible_write",
                    latency_ms=(time.perf_counter() - t0) * 1000,
                )
        return PolicyEvaluation(
            decision=Decision.ALLOW,
            rule_id="elicitation_allowed",
            reasons=["Elicitation prompt passed policy checks"],
            risk_class="reversible_write",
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
    if "allowed_resource_prefixes" in settings:
        prefixes = settings["allowed_resource_prefixes"]
        if not isinstance(prefixes, list) or not all(
            isinstance(v, str) and v.strip() for v in prefixes
        ):
            raise ValueError("expected resource prefix list")
        settings["allowed_resource_prefixes"] = list(prefixes)
    if "allowed_root_uris" in settings:
        from urllib.parse import urlsplit
        roots = settings["allowed_root_uris"]
        if not isinstance(roots, list):
            raise ValueError("expected exact file URI list")
        for uri in roots:
            if not isinstance(uri, str) or not uri.startswith("file:///"):
                raise ValueError("expected local file URI")
            parsed = urlsplit(uri)
            if (parsed.query or parsed.fragment or parsed.path.startswith("//")
                or not check_resource_uri_access(uri, ["file:///"])[0]):
                raise ValueError("invalid workspace root")
    cfg = PolicyConfig(**settings)
    for key, value in vars(cfg).items():
        if key == "max_sampling_tokens":
            if type(value) is not int or value < 0:
                raise ValueError("invalid sampling cap")
        elif key == "max_order_usd":
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ValueError("invalid cap")
        elif key in ("allowed_root_uris", "tool_controls"):
            continue
        elif key == "allowed_resource_prefixes":
            if type(value) is not list:
                raise ValueError("incorrect list type")
        elif type(value) not in (bool, set):
            raise ValueError("incorrect switch type")
    return PolicyEngine(cfg)


def load_policy(path):
    """Reject ambiguous or incomplete launch profiles before spawning a server."""
    return parse_policy(path.read_text(encoding="utf-8-sig"))


def parse_policy(text):
    import json

    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate policy setting")
        return result

    data = json.loads(text, object_pairs_hook=unique)
    if not isinstance(data, dict) or "default_allow_tools" not in data:
        raise ValueError("explicit default required")
    return policy_from_mapping(data)


class ReloadingPolicy(PolicyEngine):
    """Use an independent validated policy snapshot for each decision."""

    def __init__(self, path, loader=load_policy):
        self.loader = loader
        self.path = path.absolute()
        super().__init__(self.loader(self.path).config)

    def evaluate_tool_call(self, server_id, tool_name, args, pinned_match=True,
                           session_tainted=False, taint_sources=None, observed_hash=""):
        start = time.perf_counter()
        try:
            engine = self.loader(self.path)
        except (OSError, TypeError, ValueError, OverflowError, RecursionError):
            return PolicyEvaluation(
                decision=Decision.DENY,
                rule_id="policy_unavailable",
                reasons=["Policy file missing or invalid"],
                risk_class=classify_tool_risk(tool_name),
                latency_ms=(time.perf_counter() - start) * 1000,
            )
        return engine.evaluate_tool_call(server_id, tool_name, args, pinned_match,
                                         session_tainted, taint_sources, observed_hash)

    def filter_roots(self, roots):
        try:
            return self.loader(self.path).filter_roots(roots)
        except (OSError, TypeError, ValueError, OverflowError, RecursionError):
            return []

    def evaluate_resource_read(self, uri):
        start = time.perf_counter()
        try:
            engine = self.loader(self.path)
        except (OSError, TypeError, ValueError, OverflowError, RecursionError):
            return PolicyEvaluation(
                decision=Decision.DENY, rule_id="policy_unavailable",
                reasons=["Policy file missing or invalid"], risk_class="read_only",
                latency_ms=(time.perf_counter() - start) * 1000,
            )
        return engine.evaluate_resource_read(uri)

    def evaluate_sampling_request(self, server_id, params):
        start = time.perf_counter()
        try:
            engine = self.loader(self.path)
        except (OSError, TypeError, ValueError, OverflowError, RecursionError):
            return PolicyEvaluation(
                decision=Decision.DENY, rule_id="policy_unavailable",
                reasons=["Policy file missing or invalid"], risk_class="external_sampling",
                latency_ms=(time.perf_counter() - start) * 1000,
            )
        return engine.evaluate_sampling_request(server_id, params)

    def evaluate_elicitation(self, message):
        start = time.perf_counter()
        try:
            engine = self.loader(self.path)
        except (OSError, TypeError, ValueError, OverflowError, RecursionError):
            return PolicyEvaluation(
                decision=Decision.DENY, rule_id="policy_unavailable",
                reasons=["Policy file missing or invalid"], risk_class="reversible_write",
                latency_ms=(time.perf_counter() - start) * 1000,
            )
        return engine.evaluate_elicitation(message)
