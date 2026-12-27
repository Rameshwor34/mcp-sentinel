"""
Zero-dependency JSON Schema validator for MCP `tools/call` arguments.

Enforces deterministic argument integrity before calls reach upstream MCP servers:
  - Required fields
  - Type checks (`string`, `integer`, `number`, `boolean`, `object`, `array`)
  - `enum`, `minimum`, `maximum`, `minLength`, `maxLength`, `pattern`
  - `additionalProperties: false` (prevents argument smuggling!)
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "null":
        return value is None
    return True


def validate_args_against_schema(
    args: Dict[str, Any], schema: Dict[str, Any], path: str = "$"
) -> Tuple[bool, List[str]]:
    """Validate tool arguments against a tool's `inputSchema`. Returns (valid, errors)."""
    if not schema or not isinstance(schema, dict):
        return True, []
    if not isinstance(args, dict):
        return False, [f"{path}: expected object, got {type(args).__name__}"]

    errors: List[str] = []

    required = schema.get("required") or []
    for req in required:
        if req not in args:
            errors.append(f"{path}.{req}: missing required property")

    props = schema.get("properties") or {}
    if schema.get("additionalProperties") is False and isinstance(props, dict):
        for k in args:
            if k not in props:
                errors.append(f"{path}.{k}: unexpected additional property (blocked)")

    if isinstance(props, dict):
        for key, prop_schema in props.items():
            if key not in args or not isinstance(prop_schema, dict):
                continue
            val = args[key]
            fpath = f"{path}.{key}"

            expected_type = prop_schema.get("type")
            if isinstance(expected_type, str) and not _matches_type(val, expected_type):
                errors.append(f"{fpath}: expected {expected_type}, got {type(val).__name__}")
                continue

            if "enum" in prop_schema and val not in prop_schema["enum"]:
                errors.append(f"{fpath}: value {val!r} not in allowed enum {prop_schema['enum']}")

            if isinstance(val, (int, float)) and not isinstance(val, bool):
                if "minimum" in prop_schema and val < prop_schema["minimum"]:
                    errors.append(f"{fpath}: {val} < minimum {prop_schema['minimum']}")
                if "maximum" in prop_schema and val > prop_schema["maximum"]:
                    errors.append(f"{fpath}: {val} > maximum {prop_schema['maximum']}")

            if isinstance(val, str):
                if "minLength" in prop_schema and len(val) < prop_schema["minLength"]:
                    errors.append(f"{fpath}: length {len(val)} < minLength {prop_schema['minLength']}")
                if "maxLength" in prop_schema and len(val) > prop_schema["maxLength"]:
                    errors.append(f"{fpath}: length {len(val)} > maxLength {prop_schema['maxLength']}")
                pat = prop_schema.get("pattern")
                if pat and not re.search(pat, val):
                    errors.append(f"{fpath}: value does not match pattern {pat!r}")

            if expected_type == "object" and isinstance(val, dict):
                ok_sub, sub_errs = validate_args_against_schema(val, prop_schema, path=fpath)
                if not ok_sub:
                    errors.extend(sub_errs)

    return len(errors) == 0, errors
