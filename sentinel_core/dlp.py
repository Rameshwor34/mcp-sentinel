"""Inline DLP secret and PII detection & redaction engine."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Pattern, Tuple

# Ordered high-precision secret and PII patterns
SECRET_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{16,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]


def redact_string(text: str) -> Tuple[str, int, List[str]]:
    """Redact secrets and PII from a string. Returns (redacted_text, count, matched_types)."""
    total = 0
    matched: List[str] = []
    out = text
    for label, pattern in SECRET_PATTERNS:
        out, n = pattern.subn(f"[REDACTED:{label}]", out)
        if n > 0:
            total += n
            matched.append(label)
    return out, total, matched


def redact_value(value: Any) -> Tuple[Any, int, List[str]]:
    """Recursively redact secrets/PII in JSON-compatible structures."""
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, list):
        total = 0
        types: List[str] = []
        new_list = []
        for item in value:
            rv, c, t = redact_value(item)
            new_list.append(rv)
            total += c
            types.extend(t)
        return new_list, total, sorted(set(types))
    if isinstance(value, dict):
        total = 0
        types = []
        new_dict: Dict[str, Any] = {}
        for k, v in value.items():
            # Also mask sensitive env/key fields by name
            if isinstance(v, str) and re.search(r"(?i)(api[_-]?key|secret|password|token|private[_-]?key|credential)", str(k)):
                if len(v) > 0 and not v.startswith("[REDACTED:"):
                    new_dict[k] = "[REDACTED:KEY_NAME]"
                    total += 1
                    types.append("KEY_NAME")
                    continue
            rv, c, t = redact_value(v)
            new_dict[k] = rv
            total += c
            types.extend(t)
        return new_dict, total, sorted(set(types))
    return value, 0, []
