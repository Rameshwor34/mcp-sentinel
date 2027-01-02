"""Offline checks for a single, static tool policy. No gateway or tool is invoked."""

import math
import re

from .enterprise_authz import validate_parameter_constraints
from .models import Decision
from .policy import PolicyEngine

_REQUIRED = {"id", "server_id", "tool_name", "expect"}
_FIELDS = _REQUIRED | {
    "arguments",
    "pinned_match",
    "session_tainted",
    "observed_hash",
    "rule_id",
}
_DECISIONS = {item.value for item in Decision}


def _json_value(value):
    """Reject Python-only types, non-string object keys and invalid JSON numbers."""
    if type(value) is dict:
        return all(
            type(key) is str and _json_value(key) and _json_value(item)
            for key, item in value.items()
        )
    if type(value) is list:
        return all(_json_value(item) for item in value)
    if type(value) is str:
        value.encode("utf8")
        return True
    if type(value) is float:
        return math.isfinite(value)
    return value is None or type(value) in (int, bool)


def _validate(cases):
    if type(cases) is not list or not 1 <= len(cases) <= 500:
        raise ValueError("Expected 1 to 500 policy cases")
    ids = set()
    for index, case in enumerate(cases, 1):
        if type(case) is not dict or not _REQUIRED <= case.keys() <= _FIELDS:
            raise ValueError(f"Case {index} has missing or unknown fields")
        for key in _REQUIRED | ({"rule_id"} & case.keys()):
            text = case[key]
            if (
                type(text) is not str
                or not text
                or not text.isprintable()
                or text != text.strip()
            ):
                raise ValueError(f"Case {index} has an invalid {key}")
        if case["id"] in ids:
            raise ValueError(f"Duplicate policy case id at case {index}")
        ids.add(case["id"])
        if "::" in case["server_id"] or "::" in case["tool_name"]:
            raise ValueError(f"Case {index} requires separate server and tool names")
        if case["expect"] not in _DECISIONS:
            raise ValueError(f"Case {index} has an invalid decision")
        if any(
            type(case.get(key, False)) is not bool
            for key in ("session_tainted", "pinned_match")
        ):
            raise ValueError(f"Case {index} requires boolean flags")
        digest = case.get("observed_hash", "")
        if type(digest) is not str or (
            digest and not re.fullmatch("[0-9a-f]{64}", digest)
        ):
            raise ValueError(f"Case {index} has an invalid observed hash")
        args = case.get("arguments", {})
        try:
            valid = type(args) is dict and _json_value(args)
        except (RecursionError, UnicodeError):
            valid = False
        if not valid:
            raise ValueError(f"Case {index} requires a JSON arguments object")


def _impossible(rule):
    if not rule.get("required") or "enum" not in rule:
        return False
    bounds = {k: rule[k] for k in ("min", "max") if k in rule}
    return bool(bounds) and not any(
        validate_parameter_constraints({"v": choice}, {"v": bounds})[0]
        for choice in rule["enum"]
    )


def _lint(config):
    """Check unconditional precedence only. An incident freeze is temporary."""
    issues = []
    allowed, denied = config.allowed_tools, config.denied_tools
    if not config.default_allow_tools:
        for selector in sorted(allowed):
            # A server-specific exception to a global allow only narrows its scope.
            if selector in denied or selector.rsplit("::", 1)[-1] in denied:
                issues.append(
                    {
                        "code": "shadowed_allow",
                        "tool": selector,
                        "message": "An explicit deny takes precedence over this allow.",
                    }
                )
    for server, tools in sorted(config.tool_controls.items()):
        for name, spec in sorted(tools.items()):
            selector = f"{server}::{name}"
            if name in denied or selector in denied:
                issues.append(
                    {
                        "code": "denied_control",
                        "tool": selector,
                        "message": "Explicit denial makes these controls unreachable.",
                    }
                )
            elif (
                not config.default_allow_tools
                and name not in allowed
                and selector not in allowed
            ):
                issues.append(
                    {
                        "code": "unlisted_control",
                        "tool": selector,
                        "message": "Strict mode excludes this tool before control evaluation.",
                    }
                )
            elif any(_impossible(rule) for rule in spec.get("arguments", {}).values()):
                issues.append(
                    {
                        "code": "impossible_argument",
                        "tool": selector,
                        "message": "No choice for a required argument satisfies its numeric bounds.",
                    }
                )
    return issues


def check_policy(engine, cases=None):
    """Lint and optionally evaluate fixtures against an in-memory PolicyEngine.

    Coverage counts distinct configured selectors exercised by cases, including
    failed assertions. A bare name matches any server. Missing cases are advisory.
    This measures fixture coverage, not inventory coverage or branch coverage.
    """
    if type(engine) is not PolicyEngine:
        raise ValueError("Expected a static PolicyEngine")
    if cases is not None:
        _validate(cases)
    config = engine.config
    lint = _lint(config)
    configured = set(config.allowed_tools) | set(config.denied_tools)
    configured.update(
        f"{server}::{name}"
        for server, tools in config.tool_controls.items()
        for name in tools
    )
    exercised = set()
    results = []
    for index, case in enumerate(cases or [], 1):
        server, tool = case["server_id"], case["tool_name"]
        exercised.update((tool, f"{server}::{tool}"))
        try:
            result = engine.evaluate_tool_call(
                server,
                tool,
                case.get("arguments", {}),
                pinned_match=case.get("pinned_match", True),
                session_tainted=case.get("session_tainted", False),
                observed_hash=case.get("observed_hash", ""),
            )
        except (RecursionError, OverflowError, ValueError):
            raise ValueError(f"Could not evaluate policy case {index}") from None
        actual = result.decision.value
        expected_rule = case.get("rule_id")
        results.append(
            {
                "id": case["id"],
                "expected": case["expect"],
                "actual": actual,
                "expected_rule_id": expected_rule,
                "rule_id": result.rule_id,
                "ok": actual == case["expect"]
                and expected_rule in (None, result.rule_id),
            }
        )
    missing = sorted(configured - exercised)
    covered = len(configured) - len(missing)
    coverage = {
        "configured": len(configured),
        "covered": covered,
        "missing": missing,
        "percent": round(covered * 100 / len(configured), 2) if configured else None,
    }
    return {
        "ok": not lint and all(row["ok"] for row in results),
        "lint": lint,
        "coverage": coverage,
        "results": results,
    }
