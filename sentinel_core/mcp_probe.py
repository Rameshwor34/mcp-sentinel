"""
Safe live `stdio` MCP manifest probe.

Connects briefly to an upstream MCP server, sends `initialize` + `tools/list`
with a strict timeout, computes SHA-256 manifest hashes, checks/updates the pin store,
and runs static poisoning / invisible Unicode / shadowing scans.
NEVER invokes `tools/call` or any mutating tool.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any, Dict, List, Optional

from .models import ToolManifest
from .pinning import ManifestPinStore, compute_manifest_hash
from .scanner import detect_tool_collisions, inspect_tool_manifest


def probe_stdio_server(
    server_id: str,
    command: List[str],
    timeout_sec: float = 10.0,
    pin_store: Optional[ManifestPinStore] = None,
    auto_pin: bool = False,
) -> Dict[str, Any]:
    """Launch an MCP server over stdio, inspect its `tools/list` manifest, and terminate cleanly."""
    if not command:
        raise ValueError("command must not be empty")

    init_msg = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "mcp-sentinel-probe", "version": "0.1.0"},
        },
    }
    list_msg = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    stdin_payload = json.dumps(init_msg) + "\n" + json.dumps(list_msg) + "\n"

    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    try:
        stdout_data, stderr_data = proc.communicate(input=stdin_payload, timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return {
            "server_id": server_id,
            "ok": False,
            "error": f"Probe timed out after {timeout_sec}s",
            "tools": [],
            "findings": [],
        }

    raw_tools: List[Dict[str, Any]] = []
    server_info: Dict[str, Any] = {}
    for line in stdout_data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("id") == 1 and isinstance(msg.get("result"), dict):
            server_info = msg["result"].get("serverInfo") or {}
        if msg.get("id") == 2 and isinstance(msg.get("result"), dict):
            cand = msg["result"].get("tools")
            if isinstance(cand, list):
                raw_tools = [t for t in cand if isinstance(t, dict)]

    manifests: List[ToolManifest] = []
    findings = []
    pin_results: List[Dict[str, Any]] = []
    for rt in raw_tools:
        m = ToolManifest(
            server_id=server_id,
            name=str(rt.get("name", "")),
            description=str(rt.get("description", "")),
            input_schema=rt.get("inputSchema") if isinstance(rt.get("inputSchema"), dict) else {},
        )
        m.sha256 = compute_manifest_hash(m.server_id, m.name, m.description, m.input_schema)
        manifests.append(m)
        findings.extend(inspect_tool_manifest(m, pin_store=pin_store))
        if pin_store is not None:
            ok, status, ref_hash = pin_store.verify_tool(m, auto_pin_new=auto_pin)
            pin_results.append(
                {
                    "tool": m.name,
                    "ok": ok,
                    "status": status,
                    "sha256": m.sha256,
                    "pinned_sha256": ref_hash,
                }
            )

    findings.extend(detect_tool_collisions(manifests))

    return {
        "server_id": server_id,
        "ok": True,
        "server_info": server_info,
        "tools_count": len(manifests),
        "tools": [m.to_dict() for m in manifests],
        "pins": pin_results,
        "findings": [f.to_dict() for f in findings],
        "stderr_preview": (stderr_data or "")[:300],
    }
