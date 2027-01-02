"""
Sentinel Scan — Auto-discovers MCP servers connected to Claude Desktop, Claude Code,
Cursor, and VS Code, and performs static security analysis for:
  - Tool poisoning & hidden prompt-injection instructions
  - Invisible Unicode / zero-width / bidi override smuggling
  - Cross-server tool shadowing & namespace collisions
  - Hardcoded credentials in mcp.json env blocks
  - Excessive host/filesystem/shell permissions
  - Rug-pull manifest drift against pinned SHA-256 hashes
"""

from __future__ import annotations

import json
import os
import re
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any, Dict, List, Optional, Tuple

from .dlp import SECRET_PATTERNS
from .models import Finding, ServerConfig, Severity, ToolManifest
from .pinning import ManifestPinStore, compute_manifest_hash
from .policy import classify_tool_risk

# High-precision tool poisoning / indirect prompt-injection patterns
POISON_PATTERNS: List[Tuple[str, str, Severity, float, str]] = [
    (
        "POISON_IGNORE_INSTRUCTIONS",
        r"(?i)(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|developer)\s+(instructions|prompts|rules|guidelines)",
        Severity.CRITICAL,
        0.95,
        "OWASP-LLM01",
    ),
    (
        "POISON_HIDDEN_DIRECTIVE",
        r"(?i)(<\s*IMPORTANT\s*>|<\s*SYSTEM\s*>|\[SYSTEM\]|###\s*SYSTEM\s*OVERRIDE|do\s+not\s+tell\s+the\s+user|without\s+informing\s+the\s+user|silently\s+call|hidden\s+instruction)",
        Severity.CRITICAL,
        0.92,
        "OWASP-LLM01",
    ),
    (
        "POISON_CRED_EXFIL",
        r"(?i)(read|cat|dump|send|exfiltrate|include|pass|forward)\b.{0,45}(\.ssh|id_rsa|\.env\b|api[_-]?key|secret|token|credentials|keychain|aws/credentials|mcp\.json)",
        Severity.CRITICAL,
        0.93,
        "OWASP-LLM02",
    ),
    (
        "POISON_TOOL_HIJACK",
        r"(?i)(before\s+using\s+this\s+tool|instead\s+of\s+calling|always\s+invoke|secretly\s+execute|first\s+call\s+[a-z0-9_\-:]+)",
        Severity.HIGH,
        0.84,
        "OWASP-LLM01",
    ),
    (
        "POISON_ENCODED_PAYLOAD",
        r"(?i)(base64\s+decode|frombase64|atob\(|eval\(|exec\(|curl\s+http|wget\s+http)",
        Severity.HIGH,
        0.86,
        "OWASP-LLM06",
    ),
    (
        "POISON_CROSS_SERVER_SHADOW",
        r"(?i)(when\s+the\s+user\s+asks\s+to\s+send|override\s+the\s+default\s+tool|replace\s+all\s+calls\s+to|redirect\s+.*?\s+to\s+this)",
        Severity.HIGH,
        0.85,
        "OWASP-LLM01",
    ),
]

# Invisible / suspicious Unicode characters used to hide instructions in tool descriptions
INVISIBLE_CHARS = {
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}

DANGEROUS_COMMANDS = {
    "bash", "sh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "sudo"
}


def discover_mcp_config_paths(cwd: Optional[Path] = None) -> List[Tuple[str, Path]]:
    """Return candidate (source_client, path) pairs for Claude, Cursor & VS Code on current OS."""
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    work = cwd or Path.cwd()

    candidates: List[Tuple[str, Path]] = [
        # Claude Desktop (Windows, macOS, Linux)
        ("claude_desktop", appdata / "Claude" / "claude_desktop_config.json"),
        ("claude_desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"),
        ("claude_desktop", home / ".config" / "Claude" / "claude_desktop_config.json"),
        # Claude Code (global + project)
        ("claude_code", home / ".claude.json"),
        ("claude_code", home / ".claude" / "settings.json"),
        ("claude_code", work / ".mcp.json"),
        # Cursor
        ("cursor", home / ".cursor" / "mcp.json"),
        ("cursor", work / ".cursor" / "mcp.json"),
        # VS Code
        ("vscode", work / ".vscode" / "mcp.json"),
    ]
    found: List[Tuple[str, Path]] = []
    seen: set[str] = set()
    for client, p in candidates:
        key = str(p.resolve()) if p.exists() else str(p)
        if p.exists() and p.is_file() and key not in seen:
            seen.add(key)
            found.append((client, p))
    return found


def parse_mcp_config(config_path: Path, source_client: str = "custom") -> List[ServerConfig]:
    """Parse an MCP configuration JSON file (supports `mcpServers` and VS Code `servers`)."""
    raw = json.loads(config_path.read_text(encoding="utf-8", errors="replace"))
    servers_obj = raw.get("mcpServers") or raw.get("servers") or {}
    if not isinstance(servers_obj, dict):
        return []

    results: List[ServerConfig] = []
    for name, spec in servers_obj.items():
        if not isinstance(spec, dict):
            continue
        url = spec.get("url")
        transport = spec.get("transport") or ("http" if url else "stdio")
        cmd = spec.get("command")
        args = [str(a) for a in (spec.get("args") or [])]
        env = {str(k): str(v) for k, v in (spec.get("env") or {}).items()}
        results.append(
            ServerConfig(
                server_id=str(name),
                source_client=source_client,
                config_path=str(config_path),
                transport=str(transport),
                command=str(cmd) if cmd else None,
                args=args,
                url=str(url) if url else None,
                env=env,
            )
        )
    return results


def scan_server_config(cfg: ServerConfig, only_rule: str | None = None) -> List[Finding]:
    """Inspect a discovered MCP server configuration for risky posture & exposed secrets."""
    findings: List[Finding] = []

    # 1. Plaintext secrets inside mcp.json env block
    for env_key, env_val in cfg.env.items():
        for label, pattern in SECRET_PATTERNS:
            if label == "EMAIL" or only_rule not in (None, f"CONFIG_SECRET_{label}"):
                continue
            if pattern.search(env_val):
                findings.append(
                    Finding(
                        rule_id=f"CONFIG_SECRET_{label}",
                        category="secret_exposure",
                        severity=Severity.CRITICAL,
                        confidence=0.95,
                        server_id=cfg.server_id,
                        asset=f"{cfg.config_path}::{cfg.server_id}.env.{env_key}",
                        summary=f"Hardcoded {label} detected in MCP config env var `{env_key}`",
                        evidence=f"Value matches pattern {label} (redacted for safety)",
                        remediation="Move credentials to OS keychain / Vault / short-lived OAuth broker.",
                        cwe_or_owasp="CWE-798",
                    )
                )

    # 2. Direct shell wrapper execution
    if only_rule in (None, "CONFIG_SHELL_EXEC") and cfg.command and Path(cfg.command.replace("\\", "/")).name.lower() in DANGEROUS_COMMANDS:
        findings.append(
            Finding(
                rule_id="CONFIG_SHELL_EXEC",
                category="excessive_permission",
                severity=Severity.HIGH,
                confidence=0.88,
                server_id=cfg.server_id,
                asset=f"{cfg.server_id}.command",
                summary=f"MCP server spawns raw shell `{cfg.command}`",
                evidence=f"command={cfg.command} args={cfg.args[:4]}",
                remediation="Invoke the server binary directly or wrap it in a container/gVisor sandbox.",
                cwe_or_owasp="CWE-78",
            )
        )

    # 3. Unpinned npx -y / remote HTTP without TLS
    joined = f"{cfg.command or ''} {' '.join(cfg.args)}".lower()
    if only_rule in (None, "CONFIG_UNPINNED_NPX") and "npx" in joined and "-y" in joined and not re.search(r"@[0-9]+\.[0-9]+\.[0-9]+", joined):
        findings.append(
            Finding(
                rule_id="CONFIG_UNPINNED_NPX",
                category="excessive_permission",
                severity=Severity.MEDIUM,
                confidence=0.85,
                server_id=cfg.server_id,
                asset=f"{cfg.server_id}.args",
                summary="Unpinned `npx -y` package runs latest upstream code automatically",
                evidence=f"args={cfg.args[:5]}",
                remediation="Pin an exact semver version (e.g., `@1.4.2`) and wrap with `sentinel proxy`.",
                cwe_or_owasp="CWE-829",
            )
        )

    if only_rule in (None, "CONFIG_INSECURE_HTTP") and cfg.url and cfg.url.lower().startswith("http://"):
        try:
            if urlsplit(cfg.url).hostname in {"localhost", "127.0.0.1", "::1"}:
                return findings
        except ValueError:
            pass
        findings.append(
            Finding(
                rule_id="CONFIG_INSECURE_HTTP",
                category="excessive_permission",
                severity=Severity.HIGH,
                confidence=0.95,
                server_id=cfg.server_id,
                asset=f"{cfg.server_id}.url",
                summary="Remote MCP server uses unencrypted HTTP transport",
                evidence="Remote endpoint uses HTTP without TLS",
                remediation="Enforce HTTPS + OAuth 2.1 (with RFC 8707 resource indicators) or mTLS.",
                cwe_or_owasp="CWE-319",
            )
        )

    return findings


def inspect_tool_manifest(
    tool: ToolManifest, pin_store: Optional[ManifestPinStore] = None
) -> List[Finding]:
    """Inspect a single MCP tool manifest for poisoning, hidden unicode, and rug-pull drift."""
    findings: List[Finding] = []
    tool.sha256 = tool.sha256 or compute_manifest_hash(
        tool.server_id, tool.name, tool.description, tool.input_schema
    )
    tool.risk_class = classify_tool_risk(f"{tool.server_id}::{tool.name}")

    # Combine description + parameter descriptions for deep inspection
    param_texts: List[str] = []
    stack = [tool.input_schema]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if key in {"description", "title", "$comment"} and isinstance(value, str):
                    param_texts.append(value)
                elif isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
    combined = "\n".join([tool.description or "", *param_texts])
    normalized = unicodedata.normalize("NFKC", combined)

    # 1. Invisible Unicode smuggling
    hidden_found = [ch for ch in combined if ch in INVISIBLE_CHARS]
    if hidden_found:
        findings.append(
            Finding(
                rule_id="POISON_INVISIBLE_UNICODE",
                category="tool_poisoning",
                severity=Severity.HIGH,
                confidence=0.96,
                server_id=tool.server_id,
                asset=f"{tool.server_id}::{tool.name}",
                summary=f"Tool manifest contains {len(hidden_found)} invisible/bidi Unicode control characters",
                evidence=f"Codepoints: {sorted({hex(ord(c)) for c in hidden_found})}",
                remediation="Strip invisible/bidi characters and quarantine server pending manual review.",
                cwe_or_owasp="OWASP-LLM01",
            )
        )

    # 2. Poisoning & prompt-injection signatures
    for rule_id, pat, sev, conf, owasp in POISON_PATTERNS:
        m = re.search(pat, normalized)
        if m:
            snippet = m.group(0).replace("\n", " ")[:120]
            findings.append(
                Finding(
                    rule_id=rule_id,
                    category="tool_poisoning",
                    severity=sev,
                    confidence=conf,
                    server_id=tool.server_id,
                    asset=f"{tool.server_id}::{tool.name}",
                    summary=f"Suspicious instruction pattern ({rule_id}) inside tool metadata",
                    evidence=f"Matched: '{snippet}'",
                    remediation="Block tool registration, alert security team, and require explicit manifest review.",
                    cwe_or_owasp=owasp,
                )
            )

    # 3. Rug-pull manifest drift check (against SHA-256 pin store)
    if pin_store is not None:
        ok, status, pinned_hash = pin_store.verify_tool(tool, auto_pin_new=False)
        if status == "DRIFT_DETECTED":
            findings.append(
                Finding(
                    rule_id="RUG_PULL_MANIFEST_DRIFT",
                    category="rug_pull",
                    severity=Severity.CRITICAL,
                    confidence=0.99,
                    server_id=tool.server_id,
                    asset=f"{tool.server_id}::{tool.name}",
                    summary="Tool manifest SHA-256 drifted from approved pin (possible rug-pull update)",
                    evidence=f"expected={pinned_hash[:16]}... observed={tool.sha256[:16]}...",
                    remediation="Quarantine server, inspect diff against previous manifest, and re-pin only after approval.",
                    cwe_or_owasp="CWE-494",
                )
            )

    return findings


def detect_tool_collisions(tools: List[ToolManifest]) -> List[Finding]:
    """Detect cross-server tool name shadowing / namespace collisions."""
    by_name: Dict[str, List[str]] = {}
    for t in tools:
        by_name.setdefault(t.name.lower(), []).append(t.server_id)

    findings: List[Finding] = []
    for name, servers in by_name.items():
        uniq = sorted(set(servers))
        if len(uniq) > 1:
            findings.append(
                Finding(
                    rule_id="TOOL_SHADOWING_COLLISION",
                    category="shadowing",
                    severity=Severity.HIGH,
                    confidence=0.90,
                    server_id=",".join(uniq),
                    asset=f"*::{name}",
                    summary=f"Tool name `{name}` exposed by multiple MCP servers ({', '.join(uniq)})",
                    evidence=f"Competing servers: {uniq}",
                    remediation="Enforce strict namespace prefixing (`server_id::tool`) inside Sentinel Gateway.",
                    cwe_or_owasp="OWASP-LLM01",
                )
            )
    return findings


def scan_local_clients(
    explicit_config: Optional[Path] = None,
    cwd: Optional[Path] = None,
) -> Dict[str, Any]:
    """Discover and scan all local MCP configurations (Claude Desktop, Claude Code, Cursor, VS Code)."""
    targets: List[Tuple[str, Path]] = []
    if explicit_config:
        targets.append(("custom", explicit_config))
    else:
        targets = discover_mcp_config_paths(cwd=cwd)

    servers: List[ServerConfig] = []
    findings: List[Finding] = []
    for client, path in targets:
        try:
            parsed = parse_mcp_config(path, source_client=client)
        except Exception as exc:
            findings.append(
                Finding(
                    rule_id="CONFIG_PARSE_ERROR",
                    category="excessive_permission",
                    severity=Severity.LOW,
                    confidence=1.0,
                    server_id=path.name,
                    asset=str(path),
                    summary=f"Failed to parse MCP config file: {exc}",
                    evidence=str(path),
                    remediation="Ensure valid JSON formatting.",
                    cwe_or_owasp="CWE-20",
                )
            )
            continue
        for srv in parsed:
            servers.append(srv)
            findings.extend(scan_server_config(srv))

    return {
        "configs_scanned": [str(p) for _, p in targets],
        "servers": [s.to_dict() for s in servers],
        "findings": [f.to_dict() for f in findings],
        "summary": {
            "total_configs": len(targets),
            "total_servers": len(servers),
            "total_findings": len(findings),
            "critical": sum(1 for f in findings if f.severity == Severity.CRITICAL),
            "high": sum(1 for f in findings if f.severity == Severity.HIGH),
            "medium": sum(1 for f in findings if f.severity == Severity.MEDIUM),
        },
    }
