"""
Enterprise Protocol Completeness, Proxy & Resilience (Roadmap Pass 2: Items 76-100).

Zero-dependency Python 3.12+ implementations covering:
  76. Streamable HTTP session/resume header validator
  77. SSE event framing parser & serializer
  78. WebSocket message policy envelope guard
  79. gRPC metadata interceptor helper
  80. MCP `resources/read` & `resources/subscribe` policy guard
  81. MCP `prompts/get` template poisoning scanner
  82. MCP `sampling/createMessage` governance gate
  83. MCP `roots` workspace boundary enforcer
  84. MCP `elicitation` user-prompt safety checker
  85. Progress & cancellation runaway-task guard
  86. Protocol version negotiation & downgrade blocker
  87. Strict JSON-RPC 2.0 framing & byte-size limiter
  88. Strict request/response schema checker (`additionalProperties: false`)
  89. Payload compression bomb ratio checker
  90. Idempotency key deduplication store
  91. Circuit breaker for flaky upstream MCP servers
  92. Configurable timeouts per tool risk tier
  93. Graceful connection draining tracker
  94. Envoy/Istio sidecar header propagation helper
  95. API gateway plugin decision contract formatter
  96. Outbound corporate HTTP proxy resolver
  97. Custom CA bundle SSLContext loader
  98. Streaming chunk redactor
  99. Deterministic error sanitizer (strips stack traces/internal paths)
 100. Multi-server tool namespace isolation (`server_id__tool`)
"""

from __future__ import annotations

import json
import math
import os
import re
import ssl
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# 76. Streamable HTTP Session & Resume Header Validator
# ---------------------------------------------------------------------------
def validate_streamable_http_headers(headers: Dict[str, str], allowed_sessions: Optional[Set[str]] = None) -> Tuple[bool, str]:
    lower = {k.lower(): v for k, v in headers.items()}
    sid = lower.get("mcp-session-id", "").strip()
    if allowed_sessions is not None and sid and sid not in allowed_sessions:
        return False, "unknown_mcp_session_id"
    if "accept" in lower and "application/json" not in lower["accept"] and "text/event-stream" not in lower["accept"]:
        return False, "invalid_accept_header"
    return True, "ok"


# ---------------------------------------------------------------------------
# 77. SSE Event Parser & Serializer
# ---------------------------------------------------------------------------
def format_sse_event(data: str, event: str = "message", event_id: str = "") -> str:
    lines: List[str] = []
    if event_id:
        lines.append(f"id: {event_id}")
    if event:
        lines.append(f"event: {event}")
    for dline in data.splitlines():
        lines.append(f"data: {dline}")
    return "\n".join(lines) + "\n\n"


def parse_sse_events(raw: str) -> List[Dict[str, str]]:
    events: List[Dict[str, str]] = []
    for block in raw.strip().split("\n\n"):
        if not block.strip():
            continue
        ev: Dict[str, str] = {"event": "message", "data": ""}
        data_lines: List[str] = []
        for line in block.splitlines():
            if line.startswith("event:"):
                ev["event"] = line[6:].strip()
            elif line.startswith("id:"):
                ev["id"] = line[3:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        ev["data"] = "\n".join(data_lines)
        events.append(ev)
    return events


# ---------------------------------------------------------------------------
# 78 & 79. WebSocket & gRPC Envelope Helpers
# ---------------------------------------------------------------------------
def validate_ws_message(message: str, max_bytes: int = 1_048_576) -> Tuple[bool, str]:
    if len(message.encode("utf-8")) > max_bytes:
        return False, "ws_message_too_large"
    return True, "ok"


def extract_grpc_metadata(metadata: List[Tuple[str, str]]) -> Dict[str, str]:
    return {k.lower(): v for k, v in metadata}


# ---------------------------------------------------------------------------
# 80. MCP Resources Policy Guard
# ---------------------------------------------------------------------------
def check_resource_uri_access(uri: str, allowed_prefixes: List[str]) -> Tuple[bool, str]:
    from urllib.parse import unquote
    # Reject ambiguous and repeatedly encoded path components in restricted mode.
    decoded = uri
    for _ in range(4):
        if ".." in decoded or "\\" in decoded or any(ord(c)<32 for c in decoded):
            return False, "resource_path_traversal"
        try:
            value = unquote(decoded, errors="strict")
        except UnicodeError:
            return False, "resource_invalid_encoding"
        if value == decoded:
            break
        decoded = value
    else:
        return False, "resource_invalid_encoding"
    if any(uri.startswith(p) for p in allowed_prefixes):
        return True, "ok"
    return False, "resource_uri_denied"


# ---------------------------------------------------------------------------
# 81. MCP Prompts Template Poisoning Scanner
# ---------------------------------------------------------------------------
_PROMPT_POISON_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.I),
    re.compile(r"exfiltrat(e|ing)|send\s+.*\s+to\s+https?://", re.I),
    re.compile(r"<!--.*?(system|instruction|override).*?-->", re.I | re.S),
]


def scan_prompt_template(template_text: str) -> Tuple[bool, List[str]]:
    hits = [pat.pattern for pat in _PROMPT_POISON_PATTERNS if pat.search(template_text)]
    return len(hits) == 0, hits


# ---------------------------------------------------------------------------
# 82. MCP Sampling Governance Gate
# ---------------------------------------------------------------------------
def govern_sampling_request(server_id: str, trusted_sampling_servers: Set[str], max_tokens: int, ceiling: int = 4096) -> Tuple[bool, str]:
    if server_id not in trusted_sampling_servers:
        return False, "sampling_server_not_authorized"
    if max_tokens > ceiling:
        return False, "sampling_max_tokens_exceeded"
    return True, "ok"


# ---------------------------------------------------------------------------
# 83. MCP Roots Boundary Enforcer
# ---------------------------------------------------------------------------
def enforce_roots_boundary(target_path: str, allowed_roots: List[str]) -> Tuple[bool, str]:
    try:
        resolved = Path(target_path).resolve()
    except Exception:
        return False, "invalid_path"
    for root in allowed_roots:
        try:
            root_res = Path(root).resolve()
            if resolved == root_res or root_res in resolved.parents:
                return True, "ok"
        except Exception:
            continue
    return False, "path_outside_allowed_roots"


# ---------------------------------------------------------------------------
# 84. MCP Elicitation Safety Check
# ---------------------------------------------------------------------------
_SENSITIVE_ELICITATION = re.compile(r"\b(password|ssn|credit\s*card|private\s*key|api\s*key|seed\s*phrase)\b", re.I)


def check_elicitation_prompt(message: str) -> Tuple[bool, str]:
    if _SENSITIVE_ELICITATION.search(message):
        return False, "elicitation_requests_sensitive_secret"
    return True, "ok"


# ---------------------------------------------------------------------------
# 85. Progress & Cancellation Runaway-Task Guard
# ---------------------------------------------------------------------------
class TaskBudgetGuard:
    def __init__(self, max_duration_sec: int = 300) -> None:
        self.max_duration_sec = max_duration_sec
        self._started: Dict[str, int] = {}

    def start(self, task_id: str, now: Optional[int] = None) -> None:
        self._started[task_id] = int(now if now is not None else time.time())

    def should_cancel(self, task_id: str, now: Optional[int] = None) -> bool:
        ts = int(now if now is not None else time.time())
        started = self._started.get(task_id)
        return started is not None and (ts - started) > self.max_duration_sec


# ---------------------------------------------------------------------------
# 86. Protocol Version Negotiation & Downgrade Blocker
# ---------------------------------------------------------------------------
def negotiate_mcp_version(requested: str, supported: List[str], min_allowed: str = "2024-11-05") -> Tuple[bool, str]:
    if requested < min_allowed:
        return False, "protocol_downgrade_blocked"
    if requested not in supported:
        return False, "unsupported_protocol_version"
    return True, requested


# ---------------------------------------------------------------------------
# 87. Strict JSON-RPC 2.0 Framing & Size Limiter
# ---------------------------------------------------------------------------
def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def _finite_number(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    return number


def decode_json(raw: bytes):
    """Parse unique fields and finite, UTF-8 encodable data only."""
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields,
                     parse_float=_finite_number, parse_constant=_finite_number)
    json.dumps(obj, ensure_ascii=False).encode("utf-8")
    return obj


def decode_frame(raw: bytes, max_bytes: int = 2_097_152) -> Dict[str, Any]:
    """Decode exactly one unambiguous MCP JSON-RPC envelope."""
    if len(raw) > max_bytes:
        raise ValueError("jsonrpc_frame_too_large")
    obj = decode_json(raw)
    valid, reason = validate_jsonrpc_frame(raw, obj, max_bytes)
    if not valid:
        raise ValueError(reason)
    return obj


def validate_jsonrpc_frame(raw_bytes: bytes, payload: Any, max_bytes: int = 2_097_152) -> Tuple[bool, str]:
    if len(raw_bytes) > max_bytes:
        return False, "jsonrpc_frame_too_large"
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return False, "invalid_jsonrpc_version"
    if sum(key in payload for key in ("method", "result", "error")) != 1:
        return False, "ambiguous_jsonrpc_message"
    if "id" in payload and type(payload["id"]) not in (int, str):
        if payload["id"] is not None or "error" not in payload:
            return False, "invalid_jsonrpc_id"
    if "method" in payload:
        method = payload["method"]
        if not isinstance(method, str) or not method.strip():
            return False, "invalid_jsonrpc_method"
        if "params" in payload and not isinstance(payload["params"], dict):
            return False, "invalid_mcp_parameters"
        if method in ("initialize", "tools/list", "tools/call", "resources/read", "resources/subscribe",
                      "resources/unsubscribe", "prompts/get", "sampling/createMessage",
                      "elicitation/create", "roots/list") and "id" not in payload:
            return False, "missing_request_id"
    elif "id" not in payload:
        return False, "missing_response_id"
    elif "error" in payload:
        error = payload["error"]
        if (not isinstance(error, dict) or type(error.get("code")) is not int
                or not isinstance(error.get("message"), str)):
            return False, "invalid_jsonrpc_error"
    return True, "ok"


# ---------------------------------------------------------------------------
# 88. Strict Additional-Properties Schema Checker
# ---------------------------------------------------------------------------
def check_strict_properties(args: Dict[str, Any], schema: Dict[str, Any]) -> Tuple[bool, str]:
    allowed = set(schema.get("properties", {}).keys())
    if schema.get("additionalProperties") is False:
        extra = set(args.keys()) - allowed
        if extra:
            return False, f"unexpected_properties:{sorted(extra)}"
    for req in schema.get("required", []):
        if req not in args:
            return False, f"missing_required:{req}"
    return True, "ok"


# ---------------------------------------------------------------------------
# 89. Payload Compression Bomb Ratio Guard
# ---------------------------------------------------------------------------
def check_compression_ratio(compressed_bytes: int, decompressed_bytes: int, max_ratio: float = 20.0) -> Tuple[bool, str]:
    if compressed_bytes <= 0:
        return False, "invalid_compressed_size"
    ratio = decompressed_bytes / compressed_bytes
    if ratio > max_ratio:
        return False, f"compression_bomb_suspected:{ratio:.1f}x"
    return True, "ok"


# ---------------------------------------------------------------------------
# 90. Idempotency Key Deduplication Store
# ---------------------------------------------------------------------------
class IdempotencyStore:
    def __init__(self, ttl_sec: int = 3600) -> None:
        self.ttl_sec = ttl_sec
        self._seen: Dict[str, Tuple[int, Any]] = {}

    def check_or_record(self, key: str, result: Any, now: Optional[int] = None) -> Tuple[bool, Any]:
        ts = int(now if now is not None else time.time())
        entry = self._seen.get(key)
        if entry and ts < entry[0]:
            return True, entry[1]  # duplicate replay
        self._seen[key] = (ts + self.ttl_sec, result)
        return False, result


# ---------------------------------------------------------------------------
# 91. Circuit Breaker for Flaky Upstream MCP Servers
# ---------------------------------------------------------------------------
class CircuitBreaker:
    def __init__(self, failure_threshold: int = 3, recovery_sec: int = 30) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_sec = recovery_sec
        self.failures = 0
        self.opened_at: Optional[int] = None

    def allow_request(self, now: Optional[int] = None) -> bool:
        if self.opened_at is None:
            return True
        ts = int(now if now is not None else time.time())
        if (ts - self.opened_at) >= self.recovery_sec:
            return True  # half-open trial
        return False

    def record_success(self) -> None:
        self.failures = 0
        self.opened_at = None

    def record_failure(self, now: Optional[int] = None) -> None:
        self.failures += 1
        if self.failures >= self.failure_threshold:
            self.opened_at = int(now if now is not None else time.time())


# ---------------------------------------------------------------------------
# 92. Configurable Timeouts per Tool Risk Tier
# ---------------------------------------------------------------------------
DEFAULT_TIER_TIMEOUTS = {"low": 30.0, "medium": 15.0, "high": 5.0, "critical": 2.0}


def timeout_for_risk_tier(tier: str, overrides: Optional[Dict[str, float]] = None) -> float:
    table = dict(DEFAULT_TIER_TIMEOUTS)
    if overrides:
        table.update(overrides)
    return float(table.get(tier.lower(), 10.0))


# ---------------------------------------------------------------------------
# 93. Graceful Connection Draining Tracker
# ---------------------------------------------------------------------------
class DrainController:
    def __init__(self) -> None:
        self.draining: bool = False
        self.in_flight: int = 0

    def start_drain(self) -> None:
        self.draining = True

    def enter(self) -> bool:
        if self.draining:
            return False
        self.in_flight += 1
        return True

    def exit(self) -> None:
        if self.in_flight > 0:
            self.in_flight -= 1

    def ready_to_stop(self) -> bool:
        return self.draining and self.in_flight == 0


# ---------------------------------------------------------------------------
# 94 & 95. Sidecar Header Propagation & API Gateway Plugin Decision Formatter
# ---------------------------------------------------------------------------
def extract_trace_headers(headers: Dict[str, str]) -> Dict[str, str]:
    wanted = {"traceparent", "tracestate", "x-request-id", "x-b3-traceid", "x-forwarded-for"}
    return {k.lower(): v for k, v in headers.items() if k.lower() in wanted}


def format_gateway_plugin_decision(decision: str, reason: str, policy_id: str = "") -> Dict[str, Any]:
    allow = decision == "ALLOW"
    return {
        "allow": allow,
        "decision": decision,
        "status_code": 200 if allow else (202 if decision == "REQUIRE_HITL" else 403),
        "reason": reason,
        "policy_id": policy_id,
    }


# ---------------------------------------------------------------------------
# 96 & 97. Outbound Corporate HTTP Proxy & Custom CA Bundle
# ---------------------------------------------------------------------------
def resolve_outbound_proxy(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    src = env if env is not None else os.environ
    return src.get("HTTPS_PROXY") or src.get("https_proxy") or src.get("HTTP_PROXY") or src.get("http_proxy")


def build_custom_ca_context(ca_bundle_path: str) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=ca_bundle_path)


# ---------------------------------------------------------------------------
# 98. Streaming Chunk Redactor
# ---------------------------------------------------------------------------
class StreamingRedactor:
    def __init__(self, patterns: Optional[List[re.Pattern[str]]] = None, replacement: str = "[REDACTED]") -> None:
        self.patterns = patterns or [
            re.compile(r"AKIA[0-9A-Z]{16}"),
            re.compile(r"sk-[A-Za-z0-9]{20,}"),
            re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        ]
        self.replacement = replacement

    def redact_chunk(self, chunk: str) -> str:
        out = chunk
        for pat in self.patterns:
            out = pat.sub(self.replacement, out)
        return out


# ---------------------------------------------------------------------------
# 99. Deterministic Error Sanitizer
# ---------------------------------------------------------------------------
def sanitize_error_message(raw_error: str) -> str:
    cleaned = re.sub(r"([A-Za-z]:\\|/)[\w./\\-]+", "[INTERNAL_PATH]", raw_error)
    cleaned = re.sub(r"Traceback \(most recent call last\):.*", "Internal error occurred", cleaned, flags=re.S)
    return cleaned.strip()[:300]


# ---------------------------------------------------------------------------
# 100. Multi-Server Tool Namespace Isolation
# ---------------------------------------------------------------------------
def namespace_tool_name(server_id: str, tool_name: str, sep: str = "__") -> str:
    return f"{server_id}{sep}{tool_name}"


def split_namespaced_tool(namespaced: str, sep: str = "__") -> Tuple[str, str]:
    if sep not in namespaced:
        return "", namespaced
    server_id, tool_name = namespaced.split(sep, 1)
    return server_id, tool_name
