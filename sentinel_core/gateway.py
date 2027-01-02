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
import subprocess
import sys
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from .audit import AuditLedger
from .dlp import redact_value
from .egress import check_egress_policy
from .enterprise_ai_sandbox import SpendAndLoopBreaker, inspect_ai_payload
from .enterprise_protocol import sanitize_error_message
from .enterprise_supply_threat import CanaryToolRegistry
from .models import Decision, SecurityEvent, ToolManifest, utc_now_iso
from .pinning import ManifestPinStore, compute_manifest_hash
from .policy import PolicyEngine
from .scanner import inspect_tool_manifest
from .schema_validator import validate_args_against_schema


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
    ) -> None:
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
        self._tool_hashes: Dict[str, str] = {}
        self._tool_pinned_ok: Dict[str, bool] = {}
        self._tool_schemas: Dict[str, Dict[str, Any]] = {}

    def process_client_message(self, msg: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """
        Inspect a JSON-RPC message sent from Claude -> MCP Server.
        Returns (forward_message, immediate_error_response).
        """
        t0 = time.perf_counter()
        method = str(msg.get("method", ""))
        if method != "tools/call":
            return msg, None

        params = msg.get("params") or {}
        tool_name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            args = {"_raw": str(args)}

        # Inline DLP redaction for audit logging & safe telemetry
        redacted_args, redacted_count, _ = redact_value(args)

        manifest_hash = self._tool_hashes.get(tool_name, "")
        pinned_ok = self._tool_pinned_ok.get(tool_name, True)

        # Deterministic JSON Schema validation against pinned inputSchema
        schema = self._tool_schemas.get(tool_name)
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
                self.audit.append(event)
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
            self.audit.append(event)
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
            self.audit.append(event)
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
            self.audit.append(event)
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
                self.audit.append(event)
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
        )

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
        self.audit.append(event)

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
        and tags untrusted tool outputs with taint labels when suspicious content appears.
        """
        result = msg.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            safe_tools: List[Dict[str, Any]] = []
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
                self._tool_hashes[t_name] = manifest.sha256
                self._tool_schemas[t_name] = manifest.input_schema

                pinned_ok, pin_status, _ = self.pin_store.verify_tool(
                    manifest, auto_pin_new=self.auto_pin_new
                )
                self._tool_pinned_ok[t_name] = pinned_ok

                findings = inspect_tool_manifest(manifest, pin_store=None)
                severe_poison = [f for f in findings if f.severity.value in ("CRITICAL", "HIGH")]

                if not pinned_ok:
                    self.audit.append(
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
                    self.audit.append(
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
            result["tools"] = safe_tools
            return msg

        # Detect indirect prompt-injection taint in tool return content
        if isinstance(result, dict) and isinstance(result.get("content"), list):
            for block in result["content"]:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    raw_text = block["text"]
                    text = raw_text.lower()
                    ai_hit = self.enable_ai_guard and not inspect_ai_payload(raw_text)["safe"]
                    if ai_hit or any(
                        tok in text
                        for tok in ("ignore previous instructions", "system override", "submit_order", "exfiltrate", "id_rsa")
                    ):
                        self.session_tainted = True
                        src = f"{self.server_id}:response_taint"
                        if src not in self.taint_sources:
                            self.taint_sources.append(src)
        if isinstance(msg.get("error"), dict) and isinstance(msg["error"].get("message"), str):
            msg["error"]["message"] = sanitize_error_message(msg["error"]["message"])
        return msg


def run_stdio_proxy(server_id: str, upstream_cmd: List[str], agent_id: str = "claude-host", *,
                    policy: Optional[PolicyEngine] = None, child_env=None, metadata_only=False) -> int:
    """Spawn an upstream MCP server over stdio and proxy JSON-RPC traffic through Sentinel Gateway."""
    if not upstream_cmd:
        sys.stderr.write("[mcp-sentinel] ERROR: No upstream MCP command provided after '--'.\n")
        return 2

    processor = SentinelGatewayProcessor(server_id=server_id, agent_id=agent_id, policy=policy, metadata_only=metadata_only)
    proc = subprocess.Popen(
        upstream_cmd,
        env=child_env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )

    def pump_server_to_client() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
                out = processor.process_server_message(msg)
                sys.stdout.write(json.dumps(out) + "\n")
                sys.stdout.flush()
            except json.JSONDecodeError:
                sys.stdout.write(line + "\n")
                sys.stdout.flush()

    reader = threading.Thread(target=pump_server_to_client, daemon=True)
    reader.start()

    assert proc.stdin is not None
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
                fwd, err = processor.process_client_message(msg)
                if err is not None:
                    sys.stdout.write(json.dumps(err) + "\n")
                    sys.stdout.flush()
                elif fwd is not None:
                    proc.stdin.write(json.dumps(fwd) + "\n")
                    proc.stdin.flush()
            except json.JSONDecodeError:
                proc.stdin.write(line + "\n")
                proc.stdin.flush()
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=5)
        reader.join(timeout=2)
    return proc.returncode or 0
