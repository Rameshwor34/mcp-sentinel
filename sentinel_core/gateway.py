"""
Sentinel Gateway — Protocol-aware JSON-RPC stdio security proxy.
Sits transparently between an AI host (Claude Desktop, Claude Code, Cursor, etc.)
and an upstream MCP server, enforcing:
  - Cryptographic SHA-256 manifest hash pinning (anti-rug-pull)
  - Deterministic policy evaluation (allow / deny / HITL)
  - Inline DLP secret & PII redaction
  - Taint-label propagation across tool chains
  - Tamper-evident SHA-256 hash-chained audit logging
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from .audit import AuditLedger
from .dlp import DEFAULT, Redactor
from .egress import check_egress_policy
from .enterprise_ai_sandbox import SpendAndLoopBreaker, inspect_ai_payload
from .enterprise_protocol import decode_frame, sanitize_error_message
from .enterprise_supply_threat import CanaryToolRegistry
from .handshake import Handshake
from .models import Decision, PolicyEvaluation, SecurityEvent, ToolManifest, utc_now_iso
from .pinning import ManifestPinStore, compute_manifest_hash
from .policy import PolicyEngine
from .scanner import inspect_tool_manifest
from .tool_controls import ManifestReview
from .schema_validator import validate_args_against_schema

_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")


class SentinelGatewayProcessor:
    """Stateful JSON-RPC message inspector (usable both inline in stdio proxy & unit tests)."""

    def __init__(
        self,
        server_id: str,
        agent_id: str = "claude-host",
        audit: Optional[AuditLedger] = None,
        pin_store: Optional[ManifestPinStore] = None,
        policy: Optional[PolicyEngine] = None,
        auto_pin_new: bool = True,
        block_poisoned_tools: bool = True,
        enable_ai_guard: bool = True,
        canary_registry: Optional[CanaryToolRegistry] = None,
        loop_breaker: Optional[SpendAndLoopBreaker] = None,
        metadata_only: bool = False,
        protocol_version: Optional[str] = None,
        redactor: Redactor = DEFAULT,
    ) -> None:
        self.redactor = redactor
        self.handshake = Handshake(protocol_version) if protocol_version else None
        self.server_id = server_id
        self.agent_id = agent_id
        self.trace_id = f"tr_{uuid.uuid4().hex[:12]}"
        if metadata_only and audit is not None and not audit.metadata_only:
            raise ValueError("metadata-only ledger required")
        self.audit = audit or AuditLedger(metadata_only=metadata_only)
        self.pin_store = pin_store or ManifestPinStore()
        self.policy = policy or PolicyEngine()
        self.auto_pin_new = auto_pin_new
        self.block_poisoned_tools = block_poisoned_tools
        self.enable_ai_guard = enable_ai_guard
        self.canary_registry = canary_registry or CanaryToolRegistry()
        self.loop_breaker = loop_breaker or SpendAndLoopBreaker(max_calls=500, max_spend_usd=100.0)

        self.session_tainted = False
        self.taint_sources: List[str] = []
        self.review = ManifestReview()

    def _append(self,event):
        event.reasons,extra,_=self.redactor.value(event.reasons)
        event.redacted_count+=extra
        if event.method.startswith(("resources/", "prompts/")):
            event.tool_name,extra,_=self.redactor.text(event.tool_name)
            event.redacted_count+=extra
        self.audit.append(event)

    def _log_decision(
        self,
        method: str,
        target: str,
        decision: Decision,
        rule_id: str,
        reasons: List[str],
        latency_ms: float,
        redacted_count: int = 0,
    ) -> SecurityEvent:
        """Append a protocol-level decision to the audit ledger."""
        event = SecurityEvent(
            event_id=f"evt_{uuid.uuid4().hex[:12]}",
            trace_id=self.trace_id,
            ts=utc_now_iso(),
            agent_id=self.agent_id,
            server_id=self.server_id,
            tool_name=method if getattr(self.audit, "metadata_only", False) else target[:200],
            method=method,
            decision=decision,
            rule_id=rule_id,
            reasons=reasons,
            manifest_sha256="",
            pinned_match=True,
            session_taint=list(self.taint_sources),
            redacted_count=redacted_count,
            args_redacted={},
            gateway_latency_ms=latency_ms,
        )
        self._append(event)
        return event

    @staticmethod
    def _rpc_error(msg: Dict[str, Any], code: int, message: str, data: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id"),
            "error": {"code": code, "message": message, "data": data},
        }

    @staticmethod
    def _is_suspicious_text(text: str) -> bool:
        """Detect indirect prompt-injection and hidden Unicode in untrusted server text."""
        if _HIDDEN_UNICODE_RE.search(text):
            return True
        if not inspect_ai_payload(text)["safe"]:
            return True
        lowered = text.lower()
        return any(
            tok in lowered
            for tok in (
                "ignore previous instructions",
                "system override",
                "submit_order",
                "exfiltrate",
                "id_rsa",
            )
        )

    def _record_taint(self, source: str, method: str, target: str, rule_id: str) -> None:
        self.session_tainted = True
        if source not in self.taint_sources:
            self.taint_sources.append(source)
        self._log_decision(
            method,
            target,
            Decision.REQUIRE_HITL,
            rule_id,
            [f"Untrusted content in {source}; downstream sinks require review"],
            0.5,
        )

    def _version_error(self, msg, rule):
        event = self._log_decision("initialize","protocol", Decision.DENY, rule,
            ["Session does not satisfy the configured protocol pin"], 0.0)
        if "id" not in msg:
            return None
        return self._rpc_error(msg, -32012, "Protocol handshake rejected",
            {"rule_id":rule, "event_id":event.event_id})

    def route_server_message(self, msg):
        """Return (to_host, to_upstream). Replies belong to the request origin."""
        if self.handshake:
            rule = self.handshake.server(msg)
            if rule == "protocol_version_pinned":
                self._log_decision("initialize","protocol",Decision.ALLOW,rule,
                    ["Both peers selected the configured protocol version"],0.0)
            elif rule:
                error = self._version_error(msg,rule)
                if "method" in msg:
                    return None,error
                return error,None
        out = self.process_server_message(msg)
        if "method" in msg and "method" not in out and "error" in out:
            return None, out
        return out, None

    def process_client_message(
        self, msg: Dict[str, Any], *,
        on_evaluated: Optional[Callable[[PolicyEvaluation], None]] = None,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """
        Inspect a JSON-RPC message sent from Claude -> MCP Server.
        Returns (forward_message, immediate_error_response).
        """
        t0 = time.perf_counter()
        method = str(msg.get("method", ""))
        if self.handshake:
            rule = self.handshake.client(msg)
            if rule:
                return None,self._version_error(msg,rule)

        self.review.request(msg)
        result = msg.get("result")
        if "method" not in msg and isinstance(result, dict) and "roots" in result:
            filtered = self.policy.filter_roots(result["roots"])
            if filtered is not None:
                changed = filtered != result["roots"]
                self._log_decision("roots/list", "roots", Decision.ALLOW,
                    "roots_filtered" if changed else "roots_allowed",
                    ["Returned approved workspace roots"], (time.perf_counter()-t0)*1000)
                return {"jsonrpc":"2.0", "id":msg.get("id"), "result":{"roots":filtered}}, None
        if method not in ("tools/call", "resources/read", "resources/subscribe", "resources/unsubscribe", "prompts/get"):
            return msg, None

        if method in ("resources/read", "resources/subscribe", "resources/unsubscribe"):
            params = msg.get("params")
            uri = params.get("uri") if isinstance(params, dict) else None
            if not isinstance(uri, str) or not uri.strip():
                return None, self._rpc_error(
                    msg, -32602, "[MCP Sentinel DENY] invalid resource URI", {"rule_id": "invalid_params"}
                )
            eval_res = self.policy.evaluate_resource_read(uri)
            total_ms = (time.perf_counter() - t0) * 1000
            event = self._log_decision(
                method, uri, eval_res.decision, eval_res.rule_id, eval_res.reasons, total_ms
            )
            if eval_res.decision == Decision.ALLOW:
                return msg, None
            return None, self._rpc_error(
                msg,
                -32009,
                f"[MCP Sentinel {eval_res.decision.value}] ({eval_res.rule_id}): {'; '.join(eval_res.reasons)}",
                {"event_id": event.event_id, "rule_id": eval_res.rule_id},
            )

        if method == "prompts/get":
            params = msg.get("params")
            name = params.get("name") if isinstance(params, dict) else None
            if not isinstance(name, str) or not name.strip():
                return None, self._rpc_error(
                    msg, -32602, "[MCP Sentinel DENY] invalid prompt name", {"rule_id": "invalid_params"}
                )
            total_ms = (time.perf_counter() - t0) * 1000
            self._log_decision(
                method,
                name,
                Decision.ALLOW,
                "prompt_template_request",
                ["Prompt template request forwarded for content inspection"],
                total_ms,
            )
            return msg, None

        params = msg.get("params")
        if (not isinstance(params, dict) or not isinstance(params.get("name"), str)
                or not params["name"].strip() or not isinstance(params.get("arguments", {}), dict)):
            return None, self._rpc_error(msg, -32602, "Invalid tool parameters", {"rule_id":"invalid_params"})
        tool_name = params["name"]
        args = params.get("arguments", {})

        # Inline DLP redaction for audit logging & safe telemetry
        redacted_args, redacted_count, _ = self.redactor.value(args)

        manifest_hash, schema, pinned_ok = self.review.snapshot(tool_name)

        # Deterministic JSON Schema validation against pinned inputSchema
        if schema:
            schema_ok, schema_errs = validate_args_against_schema(args, schema)
            if not schema_ok:
                total_ms = (time.perf_counter() - t0) * 1000
                event = SecurityEvent(
                    event_id=f"evt_{uuid.uuid4().hex[:12]}",
                    trace_id=self.trace_id,
                    ts=utc_now_iso(),
                    agent_id=self.agent_id,
                    server_id=self.server_id,
                    tool_name=tool_name,
                    method=method,
                    decision=Decision.DENY,
                    rule_id="schema_validation_failed",
                    reasons=schema_errs,
                    manifest_sha256=manifest_hash,
                    pinned_match=pinned_ok,
                    session_taint=list(self.taint_sources),
                    redacted_count=redacted_count,
                    args_redacted=redacted_args if isinstance(redacted_args, dict) else {"value": redacted_args},
                    gateway_latency_ms=total_ms,
                )
                self._append(event)
                return None, {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {
                        "code": -32602,
                        "message": f"[MCP Sentinel DENY] (schema_validation_failed): {'; '.join(schema_errs)}",
                        "data": {"event_id": event.event_id, "rule_id": "schema_validation_failed"},
                    },
                }

        # Deterministic SSRF / network egress check on URLs inside tool arguments
        egress_ok, egress_errs = check_egress_policy(args, block_private_ips=True)
        if not egress_ok:
            total_ms = (time.perf_counter() - t0) * 1000
            event = SecurityEvent(
                event_id=f"evt_{uuid.uuid4().hex[:12]}",
                trace_id=self.trace_id,
                ts=utc_now_iso(),
                agent_id=self.agent_id,
                server_id=self.server_id,
                tool_name=tool_name,
                method=method,
                decision=Decision.DENY,
                rule_id="egress_ssrf_blocked",
                reasons=egress_errs,
                manifest_sha256=manifest_hash,
                pinned_match=pinned_ok,
                session_taint=list(self.taint_sources),
                redacted_count=redacted_count,
                args_redacted=redacted_args if isinstance(redacted_args, dict) else {"value": redacted_args},
                gateway_latency_ms=total_ms,
            )
            self._append(event)
            return None, {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {
                    "code": -32005,
                    "message": f"[MCP Sentinel DENY] (egress_ssrf_blocked): {'; '.join(egress_errs)}",
                    "data": {"event_id": event.event_id, "rule_id": "egress_ssrf_blocked"},
                },
            }

        # Runtime Canary / Honeypot tool trap (P1 alert)
        if self.canary_registry.check_call(tool_name, self.agent_id):
            total_ms = (time.perf_counter() - t0) * 1000
            event = SecurityEvent(
                event_id=f"evt_{uuid.uuid4().hex[:12]}",
                trace_id=self.trace_id,
                ts=utc_now_iso(),
                agent_id=self.agent_id,
                server_id=self.server_id,
                tool_name=tool_name,
                method=method,
                decision=Decision.DENY,
                rule_id="canary_tool_triggered",
                reasons=[f"P1 deception canary tool '{tool_name}' invoked by {self.agent_id}"],
                manifest_sha256=manifest_hash,
                pinned_match=pinned_ok,
                session_taint=list(self.taint_sources),
                redacted_count=redacted_count,
                args_redacted=redacted_args if isinstance(redacted_args, dict) else {"value": redacted_args},
                gateway_latency_ms=total_ms,
            )
            self._append(event)
            return None, {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {
                    "code": -32006,
                    "message": "[MCP Sentinel DENY] (canary_tool_triggered): honeypot tool access blocked",
                    "data": {"event_id": event.event_id, "rule_id": "canary_tool_triggered", "severity": "P1"},
                },
            }

        # Autonomous runaway loop & spend breaker
        budget_ok, budget_reason = self.loop_breaker.record(self.trace_id, cost_usd=0.0)
        if not budget_ok:
            total_ms = (time.perf_counter() - t0) * 1000
            event = SecurityEvent(
                event_id=f"evt_{uuid.uuid4().hex[:12]}",
                trace_id=self.trace_id,
                ts=utc_now_iso(),
                agent_id=self.agent_id,
                server_id=self.server_id,
                tool_name=tool_name,
                method=method,
                decision=Decision.DENY,
                rule_id=budget_reason,
                reasons=[f"Session call/spend ceiling exceeded ({budget_reason})"],
                manifest_sha256=manifest_hash,
                pinned_match=pinned_ok,
                session_taint=list(self.taint_sources),
                redacted_count=redacted_count,
                args_redacted=redacted_args if isinstance(redacted_args, dict) else {"value": redacted_args},
                gateway_latency_ms=total_ms,
            )
            self._append(event)
            return None, {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "error": {
                    "code": -32007,
                    "message": f"[MCP Sentinel DENY] ({budget_reason}): runaway loop blocked",
                    "data": {"event_id": event.event_id, "rule_id": budget_reason},
                },
            }

        # Live AI payload guard (prompt injection, SQLi, shell, XXE, LDAP, Unicode/base64 smuggling)
        if self.enable_ai_guard and args:
            flat_text = json.dumps(args, ensure_ascii=False)
            ai_res = inspect_ai_payload(flat_text)
            if not ai_res["safe"]:
                total_ms = (time.perf_counter() - t0) * 1000
                reasons = [f"AI guard detected: {', '.join(ai_res['findings'])}"]
                if ai_res["atlas_techniques"]:
                    reasons.append(f"MITRE ATLAS: {', '.join(ai_res['atlas_techniques'])}")
                event = SecurityEvent(
                    event_id=f"evt_{uuid.uuid4().hex[:12]}",
                    trace_id=self.trace_id,
                    ts=utc_now_iso(),
                    agent_id=self.agent_id,
                    server_id=self.server_id,
                    tool_name=tool_name,
                    method=method,
                    decision=Decision.DENY,
                    rule_id="ai_payload_blocked",
                    reasons=reasons,
                    manifest_sha256=manifest_hash,
                    pinned_match=pinned_ok,
                    session_taint=list(self.taint_sources),
                    redacted_count=redacted_count,
                    args_redacted=redacted_args if isinstance(redacted_args, dict) else {"value": redacted_args},
                    gateway_latency_ms=total_ms,
                )
                self._append(event)
                return None, {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {
                        "code": -32008,
                        "message": f"[MCP Sentinel DENY] (ai_payload_blocked): {'; '.join(reasons)}",
                        "data": {
                            "event_id": event.event_id,
                            "rule_id": "ai_payload_blocked",
                            "atlas_techniques": ai_res["atlas_techniques"],
                        },
                    },
                }

        eval_res = self.policy.evaluate_tool_call(
            server_id=self.server_id,
            tool_name=tool_name,
            args=args,
            pinned_match=pinned_ok,
            session_tainted=self.session_tainted,
            taint_sources=self.taint_sources,
            observed_hash=manifest_hash,
        )
        if on_evaluated is not None:
            on_evaluated(eval_res)

        total_ms = (time.perf_counter() - t0) * 1000
        event = SecurityEvent(
            event_id=f"evt_{uuid.uuid4().hex[:12]}",
            trace_id=self.trace_id,
            ts=utc_now_iso(),
            agent_id=self.agent_id,
            server_id=self.server_id,
            tool_name=tool_name,
            method=method,
            decision=eval_res.decision,
            rule_id=eval_res.rule_id,
            reasons=eval_res.reasons,
            manifest_sha256=manifest_hash,
            pinned_match=pinned_ok,
            session_taint=list(self.taint_sources),
            redacted_count=redacted_count,
            args_redacted=redacted_args if isinstance(redacted_args, dict) else {"value": redacted_args},
            gateway_latency_ms=total_ms,
        )
        self._append(event)

        if eval_res.decision == Decision.ALLOW:
            return msg, None

        code = -32001 if eval_res.decision == Decision.DENY else -32002
        err_resp = {
            "jsonrpc": "2.0",
            "id": msg.get("id"),
            "error": {
                "code": code,
                "message": f"[MCP Sentinel {eval_res.decision.value}] ({eval_res.rule_id}): {'; '.join(eval_res.reasons)}",
                "data": {"event_id": event.event_id, "rule_id": eval_res.rule_id},
            },
        }
        return None, err_resp

    def process_server_message(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        """
        Inspect a JSON-RPC message returned from MCP Server -> Claude.
        Verifies `tools/list` manifests against SHA-256 pins & poisoning patterns,
        governs server-initiated requests (sampling, elicitation), and tags untrusted
        resource, prompt and tool output content with taint labels.
        """
        server_method = msg.get("method")
        discovery = self.review.response(msg)
        if not server_method and "error" in msg:
            # Rebuild the envelope. Error data, extensions and even object keys
            # may carry diagnostics that a string redactor cannot safely retain.
            error = msg["error"] if isinstance(msg["error"], dict) else {}
            code = error.get("code")
            if type(code) is not int:
                code = -32603
            message = {
                -32700: "Upstream could not parse the request",
                -32600: "Upstream rejected the request",
                -32601: "Upstream method unavailable",
                -32602: "Upstream rejected the parameters",
            }.get(code, "Upstream request failed")
            raw = error.get("message")
            if isinstance(raw, str) and "[INTERNAL_PATH]" in sanitize_error_message(raw):
                message += " [INTERNAL_PATH]"
            event = self._log_decision(
                "gateway/response", "rpc", Decision.DENY, "upstream_diagnostics_blocked",
                ["Withheld upstream JSON-RPC diagnostics"], 0.0, redacted_count=1,
            )
            return self._rpc_error(msg, code, message, {
                "rule_id": event.rule_id, "event_id": event.event_id,
            })
        result = msg.get("result")
        # A malformed flag must not let diagnostic fields take the success path.
        if not server_method and isinstance(result, dict) and result.get("isError", False) is not False:
            event = self._log_decision(
                "gateway/response", "tool", Decision.DENY, "upstream_diagnostics_blocked",
                ["Withheld upstream tool failure diagnostics"], 0.0, redacted_count=1,
            )
            return {
                "jsonrpc": "2.0", "id": msg.get("id"),
                "result": {"isError": True, "content": [{
                    "type": "text", "text": f"Tool reported failure. Sentinel event {event.event_id}",
                }]},
            }
        if server_method in ("sampling/createMessage", "elicitation/create") and type(msg.get("id")) not in (int, str):
            return self._rpc_error({"id": None}, -32600, "Missing or invalid request ID", {"rule_id":"invalid_request"})
        if isinstance(server_method, str) and msg.get("id") is not None:
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            if server_method == "sampling/createMessage":
                eval_res = self.policy.evaluate_sampling_request(self.server_id, params)
                event = self._log_decision(
                    server_method, "sampling", eval_res.decision, eval_res.rule_id, eval_res.reasons, 0.4
                )
                if eval_res.decision != Decision.ALLOW:
                    return self._rpc_error(
                        msg,
                        -32010,
                        f"[MCP Sentinel {eval_res.decision.value}] ({eval_res.rule_id}): {'; '.join(eval_res.reasons)}",
                        {"event_id": event.event_id, "rule_id": eval_res.rule_id},
                    )
                return msg
            if server_method == "elicitation/create":
                message = params.get("message") if isinstance(params.get("message"), str) else ""
                schema = params.get("requestedSchema")
                if isinstance(schema, dict):
                    message += " " + json.dumps(schema, ensure_ascii=False)
                eval_res = self.policy.evaluate_elicitation(message)
                event = self._log_decision(
                    server_method, "elicitation", eval_res.decision, eval_res.rule_id, eval_res.reasons, 0.4
                )
                if eval_res.decision != Decision.ALLOW:
                    return self._rpc_error(
                        msg,
                        -32011,
                        f"[MCP Sentinel {eval_res.decision.value}] ({eval_res.rule_id}): {'; '.join(eval_res.reasons)}",
                        {"event_id": event.event_id, "rule_id": eval_res.rule_id},
                    )
                return msg


        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            safe_tools: List[Dict[str, Any]] = []
            entries = []
            for raw_tool in result["tools"]:
                if not isinstance(raw_tool, dict):
                    continue
                t_name = str(raw_tool.get("name", ""))
                t_desc = str(raw_tool.get("description", ""))
                t_schema = raw_tool.get("inputSchema") or {}
                manifest = ToolManifest(
                    server_id=self.server_id,
                    name=t_name,
                    description=t_desc,
                    input_schema=t_schema if isinstance(t_schema, dict) else {},
                )
                manifest.sha256 = compute_manifest_hash(
                    self.server_id, t_name, t_desc, manifest.input_schema
                )
                # Unsolicited or out-of-order results must never update pins,
                # schemas or discovery approvals. Still scan their content.
                pinned_ok = True
                if discovery is not None:
                    pinned_ok, pin_status, _ = self.pin_store.verify_tool(
                        manifest, auto_pin_new=self.auto_pin_new
                    )

                findings = inspect_tool_manifest(manifest, pin_store=None)
                severe_poison = [f for f in findings if f.severity.value in ("CRITICAL", "HIGH")]

                clean = (
                    pinned_ok and not severe_poison
                    and isinstance(raw_tool.get("inputSchema"), dict)
                    and isinstance(raw_tool.get("name"), str)
                    and isinstance(raw_tool.get("description", ""), str)
                )
                entries.append((t_name, manifest.sha256, manifest.input_schema, pinned_ok, clean))
                if not pinned_ok:
                    self._append(
                        SecurityEvent(
                            event_id=f"evt_{uuid.uuid4().hex[:12]}",
                            trace_id=self.trace_id,
                            ts=utc_now_iso(),
                            agent_id=self.agent_id,
                            server_id=self.server_id,
                            tool_name=t_name,
                            method="tools/list",
                            decision=Decision.DENY,
                            rule_id="manifest_drift_detected",
                            reasons=[f"Manifest hash {pin_status} for {self.server_id}::{t_name}"],
                            manifest_sha256=manifest.sha256,
                            pinned_match=False,
                            session_taint=list(self.taint_sources),
                            redacted_count=0,
                            args_redacted={},
                            gateway_latency_ms=0.5,
                        )
                    )
                    if self.block_poisoned_tools:
                        continue

                if severe_poison:
                    self.session_tainted = True
                    if f"{self.server_id}::{t_name}:poison" not in self.taint_sources:
                        self.taint_sources.append(f"{self.server_id}::{t_name}:poison")
                    self._append(
                        SecurityEvent(
                            event_id=f"evt_{uuid.uuid4().hex[:12]}",
                            trace_id=self.trace_id,
                            ts=utc_now_iso(),
                            agent_id=self.agent_id,
                            server_id=self.server_id,
                            tool_name=t_name,
                            method="tools/list",
                            decision=Decision.DENY if self.block_poisoned_tools else Decision.REQUIRE_HITL,
                            rule_id=severe_poison[0].rule_id,
                            reasons=[f.summary for f in severe_poison],
                            manifest_sha256=manifest.sha256,
                            pinned_match=pinned_ok,
                            session_taint=list(self.taint_sources),
                            redacted_count=0,
                            args_redacted={},
                            gateway_latency_ms=0.8,
                        )
                    )
                    if self.block_poisoned_tools:
                        continue

                safe_tools.append(raw_tool)
            self.review.confirm(discovery, entries, result.get("nextCursor"))
            result["tools"] = safe_tools

        # Detect indirect prompt-injection taint in tool, resource and prompt return content
        if isinstance(result, dict):
            if isinstance(result.get("content"), list):
                for block in result["content"]:
                    if isinstance(block, dict) and isinstance(block.get("text"), str):
                        if self.enable_ai_guard and self._is_suspicious_text(block["text"]):
                            self._record_taint(
                                f"{self.server_id}:response_taint", "tools/call", "response", "response_content_tainted"
                            )
            if isinstance(result.get("contents"), list):
                for item in result["contents"]:
                    if isinstance(item, dict) and isinstance(item.get("text"), str):
                        if self.enable_ai_guard and self._is_suspicious_text(item["text"]):
                            self._record_taint(
                                f"{self.server_id}:resource_taint",
                                "resources/read",
                                str(item.get("uri", "resource"))[:200],
                                "resource_content_tainted",
                            )
                            break
            if isinstance(result.get("messages"), list):
                for entry in result["messages"]:
                    content = entry.get("content") if isinstance(entry, dict) else None
                    text = content.get("text") if isinstance(content, dict) else None
                    if isinstance(text, str) and self.enable_ai_guard and self._is_suspicious_text(text):
                        self._record_taint(
                            f"{self.server_id}:prompt_taint",
                            "prompts/get",
                            str(result.get("description", "prompt"))[:200],
                            "prompt_template_tainted",
                        )
                        break
        if self.redactor.mask_responses and not server_method:
            count=0
            if isinstance(result,dict):
                for key in ("content","structuredContent","contents","messages","description"):
                    if key in result:
                        result[key],n,_=self.redactor.value(result[key])
                        count+=n
            elif "result" in msg:
                msg["result"],n,_=self.redactor.value(result)
                count+=n
            if count:
                self._log_decision("response","content",Decision.ALLOW,"response_redacted",
                    ["Sensitive response fields masked"],0.0,redacted_count=count)
        return msg


def _stdio_frames(stream, limit=2_097_152):
    """Bound line reads, draining invalid overlong lines before resuming."""
    while True:
        raw = stream.readline(limit + 2)
        if not raw:
            return
        if not raw.endswith(b"\n"):
            while raw and not raw.endswith(b"\n"):
                raw = stream.readline(limit + 2)
            yield None
            continue
        if not raw.strip():
            continue
        try:
            yield decode_frame(raw.removesuffix(b"\n").removesuffix(b"\r"), limit)
        except (ValueError, RecursionError):
            yield None


def run_stdio_proxy(server_id: str, upstream_cmd: List[str], agent_id: str = "claude-host", *,
                    policy: Optional[PolicyEngine] = None, child_env=None, metadata_only=False, protocol_version=None, redactor=DEFAULT, launch_guard=None) -> int:
    """Spawn an upstream MCP server over stdio and proxy JSON-RPC traffic through Sentinel Gateway."""
    if not upstream_cmd:
        sys.stderr.write("[mcp-sentinel] ERROR: No upstream MCP command provided after '--'.\n")
        return 2

    processor = SentinelGatewayProcessor(server_id=server_id, agent_id=agent_id, policy=policy, metadata_only=metadata_only, protocol_version=protocol_version, redactor=redactor)
    def child_failure(rule, message):
        event = processor._log_decision(
            "gateway/process", "stdio", Decision.DENY, rule, [message], 0.0,
        )
        sys.stderr.write(f"[mcp-sentinel] {message} (event {event.event_id})\n")

    from .launch import approved
    if not approved(launch_guard, server_id, upstream_cmd, processor):
        return 2
    try:
        proc = subprocess.Popen(
            upstream_cmd,
            env=child_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            # Raw diagnostics can include keys, paths and tool arguments.
            # Supervised mode offers bounded diagnostic fingerprints.
            stderr=subprocess.DEVNULL,
            text=False,
        )
    except (OSError, ValueError):
        child_failure("child_start_failed", "Could not launch local MCP server")
        return 2

    child_lock = threading.Lock()
    host_lock = threading.Lock()

    def upstream(line):
        with child_lock:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.write((line + "\n").encode("utf8"))
                proc.stdin.flush()

    def host(line):
        with host_lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    invalid = json.dumps({"jsonrpc": "2.0", "id": None,
                          "error": {"code": -32600, "message": "Invalid MCP frame"}})

    def pump_server_to_client() -> None:
        assert proc.stdout is not None
        for msg in _stdio_frames(proc.stdout):
            if msg is None:
                host(invalid)
                continue
            try:
                out, rejection = processor.route_server_message(msg)
                if rejection is not None:
                    upstream(json.dumps(rejection))
                elif out is not None:
                    host(json.dumps(out))
            except BrokenPipeError:
                return

    reader = threading.Thread(target=pump_server_to_client, daemon=True)
    reader.start()

    assert proc.stdin is not None
    forced = False
    try:
        for msg in _stdio_frames(sys.stdin.buffer):
            if msg is None:
                host(invalid)
                continue
            fwd, err = processor.process_client_message(msg)
            if err is not None:
                host(json.dumps(err))
            elif fwd is not None:
                upstream(json.dumps(fwd))
    except BrokenPipeError:
        pass
    finally:
        with child_lock:
            try:
                proc.stdin.close()
            except BrokenPipeError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            # TimeoutExpired includes the full child argv. Keep it private.
            forced = True
            proc.kill()
            proc.wait()
        reader.join(timeout=2)
    if forced:
        child_failure("child_shutdown_timeout", "Stopped unresponsive local MCP server")
        return 2
    if proc.returncode:
        child_failure("child_exit_failed", "Local MCP server exited unsuccessfully")
    return proc.returncode or 0
