"""
Official Zero-Dependency Python SDK for MCP Sentinel + Agent Framework Guard Wrappers.

Works with LangChain, LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, and Anthropic SDK
tool-call hooks via `guard_tool_call(...)` and queries the Control Plane via `SentinelClient`.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Callable, Dict, Optional

from sentinel_core.gateway import SentinelGatewayProcessor


class SentinelClient:
    """HTTP client for the MCP Sentinel Control Plane API."""

    def __init__(self, base_url: str = "http://127.0.0.1:8420", bearer_token: str = "", timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.bearer_token = bearer_token
        self.timeout = timeout

    def _get_json(self, path: str) -> Dict[str, Any]:
        req = urllib.request.Request(f"{self.base_url}{path}", method="GET")
        if self.bearer_token:
            req.add_header("Authorization", f"Bearer {self.bearer_token}")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def health(self) -> Dict[str, Any]:
        return self._get_json("/healthz")

    def enterprise_status(self) -> Dict[str, Any]:
        return self._get_json("/api/enterprise/status")

    def compliance_crosswalk(self) -> Dict[str, Any]:
        return self._get_json("/api/compliance/crosswalk")

    def ciso_kpi(self) -> Dict[str, Any]:
        return self._get_json("/api/ciso/kpi")

    def verify_audit(self) -> Dict[str, Any]:
        return self._get_json("/api/audit/verify")


def guard_tool_call(
    processor: SentinelGatewayProcessor,
    tool_name: str,
    arguments: Dict[str, Any],
    executor: Callable[[Dict[str, Any]], Any],
    call_id: str = "sdk-1",
) -> Any:
    """Wrap any LangChain/OpenAI/Anthropic/custom agent tool function with Sentinel enforcement."""
    msg = {
        "jsonrpc": "2.0",
        "id": call_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    fwd, err = processor.process_client_message(msg)
    if err is not None:
        raise PermissionError(err.get("error", {}).get("message", "Blocked by MCP Sentinel"))
    result = executor((fwd or msg)["params"]["arguments"])
    processor.process_server_message({"jsonrpc": "2.0", "id": call_id, "result": {"content": [{"type": "text", "text": str(result)}]}})
    return result
