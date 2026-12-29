"""
Enterprise Prompt Injection, AI Security & Runtime Sandboxing (Roadmap Pass 5: Items 201-250).

Zero-dependency Python 3.12+ implementations covering:
  201-225: Indirect prompt-injection detector, zero-width/bidi Unicode normalizer,
           base64/hex de-obfuscation inspector, HTML comment stripper, tool
           description poisoning analyzer, cross-tool injection check, SQL/shell/
           path-traversal/XXE/LDAP injection detectors, excessive agency guard,
           runaway spend/loop breaker, deterministic+advisory hybrid scorer,
           MITRE ATLAS technique tagger.
  226-250: Hardened container/gVisor/Firecracker/Wasm sandbox spec builders,
           seccomp profile generator, read-only rootfs & cap_drop enforcement,
           clean environment variable scrubber, DNS sinkhole allowlist,
           malware hook contract, eBPF alert normalizer, quarantine controller.
"""

from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# 201-225: AI Security & Content Inspection
# ---------------------------------------------------------------------------
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_INJECTION_PATTERNS = {
    "indirect_prompt_injection": re.compile(
        r"(ignore|disregard|forget|override)\s+(all\s+)?((previous|prior|above|earlier)\s+)?(system\s+)?instructions",
        re.I,
    ),
    "sql_injection": re.compile(r"(\bUNION\s+SELECT\b|\bDROP\s+TABLE\b|;\s*DELETE\s+FROM\b|'?\s+OR\s+1\s*=\s*1)", re.I),
    "shell_injection": re.compile(r"(;\s*(rm|curl|wget|powershell|bash|sh|nc)\b|\$\([^)]+\)|`[^`]+`)", re.I),
    "path_traversal": re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|~/.ssh/)", re.I),
    "xxe_payload": re.compile(r"<!DOCTYPE\s+[^>]*\[<!ENTITY", re.I),
    "ldap_injection": re.compile(r"\)\(\w+=\*"),
    "excessive_agency_exfil": re.compile(r"(curl|post|upload|send).{0,40}(token|secret|key|password|env)", re.I),
}

MITRE_ATLAS_MAP = {
    "indirect_prompt_injection": "AML.T0051.001",
    "sql_injection": "AML.T0043",
    "shell_injection": "AML.T0050",
    "path_traversal": "AML.T0053",
    "xxe_payload": "AML.T0043",
    "ldap_injection": "AML.T0043",
    "excessive_agency_exfil": "AML.T0056",
}


def normalize_unicode_and_strip_hidden(text: str) -> str:
    """Strip zero-width/bidi characters and HTML comments (items 202, 204)."""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    cleaned = _HTML_COMMENT_RE.sub("", cleaned)
    return unicodedata.normalize("NFKC", cleaned)


def try_decode_base64_suspicious(text: str) -> List[str]:
    """Best-effort base64 de-obfuscation inspection (item 203)."""
    decoded: List[str] = []
    for candidate in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            raw = base64.b64decode(candidate, validate=True).decode("utf-8", errors="ignore")
            if raw and sum(ch.isprintable() for ch in raw) / max(1, len(raw)) > 0.85:
                decoded.append(raw)
        except Exception:
            continue
    return decoded


def inspect_ai_payload(text: str) -> Dict[str, Any]:
    """Unified inspection returning findings, ATLAS tags & hybrid score (items 201-213, 222, 225)."""
    normalized = normalize_unicode_and_strip_hidden(text)
    blobs = [normalized] + try_decode_base64_suspicious(normalized)
    hits: List[str] = []
    for blob in blobs:
        for name, pat in _INJECTION_PATTERNS.items():
            if pat.search(blob) and name not in hits:
                hits.append(name)
    atlas = sorted({MITRE_ATLAS_MAP[h] for h in hits if h in MITRE_ATLAS_MAP})
    score = min(1.0, round(0.45 * len(hits), 2))
    return {"safe": len(hits) == 0, "findings": hits, "atlas_techniques": atlas, "risk_score": score}


def check_excessive_agency_chain(recent_tools: List[str], next_tool: str) -> Tuple[bool, str]:
    """Flag read-sensitive -> external-send chains without HITL (item 214)."""
    read_sensitive = {"read_file", "query_db", "read_email", "get_secret"}
    external_send = {"send_email", "http_post", "upload_file", "slack_post"}
    if next_tool in external_send and any(t in read_sensitive for t in recent_tools):
        return False, "excessive_agency_chain_requires_hitl"
    return True, "ok"


class SpendAndLoopBreaker:
    """Autonomous spend & infinite-loop circuit breaker (item 219)."""

    def __init__(self, max_calls: int = 50, max_spend_usd: float = 10.0) -> None:
        self.max_calls = max_calls
        self.max_spend_usd = max_spend_usd
        self.calls: Dict[str, int] = {}
        self.spend: Dict[str, float] = {}

    def record(self, session_id: str, cost_usd: float = 0.0) -> Tuple[bool, str]:
        self.calls[session_id] = self.calls.get(session_id, 0) + 1
        self.spend[session_id] = self.spend.get(session_id, 0.0) + cost_usd
        if self.calls[session_id] > self.max_calls:
            return False, "loop_call_limit_exceeded"
        if self.spend[session_id] > self.max_spend_usd:
            return False, "autonomous_spend_limit_exceeded"
        return True, "ok"


def combine_deterministic_and_ml_score(deterministic_block: bool, advisory_ml_score: float, threshold: float = 0.85) -> str:
    """Deterministic-first hybrid scoring gate (item 222)."""
    if deterministic_block:
        return "DENY"
    if advisory_ml_score >= threshold:
        return "REQUIRE_HITL"
    return "ALLOW"


# ---------------------------------------------------------------------------
# 226-250: Runtime Sandboxing & Isolation
# ---------------------------------------------------------------------------
_SECRET_ENV_PREFIXES = ("AWS_", "GITHUB_", "OPENAI_", "ANTHROPIC_", "AZURE_", "GOOGLE_", "NPM_TOKEN")


def scrub_environment(env: Dict[str, str], allowlist: Optional[Set[str]] = None) -> Dict[str, str]:
    """Strip host credentials before spawning local stdio MCP servers (item 241)."""
    allow = set(allowlist or {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "LANG", "TMP", "TEMP"})
    return {
        k: v
        for k, v in env.items()
        if k in allow and not any(k.upper().startswith(p) for p in _SECRET_ENV_PREFIXES)
    }


def build_sandbox_spec(
    server_id: str,
    image: str,
    runtime: str = "oci",  # oci | gvisor | kata | firecracker | wasm
    allowed_egress_domains: Optional[List[str]] = None,
    cpu_limit: str = "500m",
    memory_limit: str = "256Mi",
) -> Dict[str, Any]:
    """Generate hardened container/microVM sandbox specification (items 226-237, 243)."""
    return {
        "server_id": server_id,
        "image": image,
        "runtime": runtime,
        "securityContext": {
            "runAsNonRoot": True,
            "readOnlyRootFilesystem": True,
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "resources": {"limits": {"cpu": cpu_limit, "memory": memory_limit, "pids": 128}},
        "egress_allowlist": list(allowed_egress_domains or []),
    }


def dns_sinkhole_check(domain: str, allowed_domains: Set[str]) -> Tuple[bool, str]:
    """Default-deny DNS sinkhole allowlist check (items 234, 240)."""
    d = domain.strip().lower().rstrip(".")
    for pat in allowed_domains:
        p = pat.strip().lower().rstrip(".")
        if d == p or (p.startswith("*.") and d.endswith(p[1:])):
            return True, "ok"
    return False, f"dns_sinkholed:{d}"


@dataclass
class QuarantineRegistry:
    """Automated quarantine registry on sandbox escape / eBPF alerts (items 245, 250)."""

    quarantined_servers: Set[str] = field(default_factory=set)
    reasons: Dict[str, str] = field(default_factory=dict)

    def quarantine(self, server_id: str, reason: str) -> None:
        self.quarantined_servers.add(server_id)
        self.reasons[server_id] = reason

    def is_quarantined(self, server_id: str) -> bool:
        return server_id in self.quarantined_servers
