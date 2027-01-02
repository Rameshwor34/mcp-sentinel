"""Inline DLP secret and PII detection & redaction engine."""

from __future__ import annotations

import re
from typing import Any, List, Pattern, Tuple

# Ordered high-precision secret and PII patterns
SECRET_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{16,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]


# Grouped or ungrouped ASCII numbers. Check each candidate before masking.
PAN = re.compile(r"(?<![0-9])[0-9](?:[ -]?[0-9]){12,18}(?![0-9])")
SENSITIVE = re.compile(
    r"(?i)(api[_-]?key|secret|password|token|private[_-]?key|credential)"
)


class Redactor:
    """Session-local literal vocabulary and safe placeholders for redacted fields."""

    def __init__(self, terms=None, template="[REDACTED:{type}]", mask_responses=False):
        if terms is None:
            terms = []
        if (
            not isinstance(terms, list)
            or len(terms) > 100
            or any(
                not isinstance(term, str) or not 2 <= len(term.strip()) <= 128
                for term in terms
            )
        ):
            raise ValueError("Expected up to 100 literal terms")
        if (
            not isinstance(template, str)
            or len(template) > 64
            or not re.fullmatch(
                r"[A-Za-z0-9 _:\[\]<>-]*\{type\}[A-Za-z0-9 _:\[\]<>-]*", template
            )
            or type(mask_responses) is not bool
        ):
            raise ValueError("Invalid redaction settings")
        self.template = template
        self.mask_responses = mask_responses
        self.terms = (
            re.compile(
                "|".join(
                    re.escape(term) for term in sorted(terms, key=len, reverse=True)
                ),
                re.I,
            )
            if terms
            else None
        )

    def label(self, kind):
        return self.template.replace("{type}", kind)

    def text(self, text):
        from .enterprise_policy_dlp import luhn_valid

        count = 0
        matches = []

        def mask_card(match):
            nonlocal count
            if not luhn_valid(match[0]):
                return match[0]
            count += 1
            return self.label("PAN")

        for label, pattern in SECRET_PATTERNS:
            text, n = pattern.subn(self.label(label), text)
            if n:
                count += n
                matches.append(label)
        before = count
        text = PAN.sub(mask_card, text)
        if before != count:
            matches.append("PAN")
        if self.terms:
            text, n = self.terms.subn(self.label("DICTIONARY"), text)
            if n:
                count += n
                matches.append("DICTIONARY")
        return text, count, matches

    def value(self, value):
        from .enterprise_policy_dlp import luhn_valid

        if isinstance(value, str):
            return self.text(value)
        if type(value) is int and 10**12 <= value < 10**19 and luhn_valid(str(value)):
            return self.label("PAN"), 1, ["PAN"]
        if not isinstance(value, (dict, list)):
            return value, 0, []
        total = 0
        labels = set()
        output = {} if isinstance(value, dict) else []
        for key, item in value.items() if isinstance(value, dict) else enumerate(value):
            if (
                isinstance(key, str)
                and SENSITIVE.search(key)
                and item is not None
                and item != ""
            ):
                masked, n, kinds = self.label("KEY_NAME"), 1, ["KEY_NAME"]
            else:
                masked, n, kinds = self.value(item)
            total += n
            labels.update(kinds)
            if isinstance(output, list):
                output.append(masked)
            else:
                output[key] = masked
        return output, total, sorted(labels)


DEFAULT = Redactor()


def redact_string(text: str) -> Tuple[str, int, List[str]]:
    return DEFAULT.text(text)


def redact_value(value: Any) -> Tuple[Any, int, List[str]]:
    return DEFAULT.value(value)


def load_profile(path):
    import json

    if path is None:
        return DEFAULT
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("DLP profile too large")

    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("Duplicate profile field")
        return obj

    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(data, dict) or data.get("terms", []) is None:
        raise ValueError("Expected DLP settings")
    return Redactor(**data)
