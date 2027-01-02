"""Validated server and tool specific access classifications and argument rules."""

from copy import deepcopy
import math
import re
from threading import Lock

from .enterprise_authz import classify_tool_mutability, validate_parameter_constraints


def _number(value):
    return type(value) is int or type(value) is float and math.isfinite(value)


def _items(value):
    if not isinstance(value, dict) or not all(
        isinstance(k, str) and k.strip() and k == k.strip() for k in value
    ):
        raise ValueError("Expected an object with nonempty names")
    return value.items()


def validate_controls(controls):
    for server, tools in _items(controls):
        for tool, spec in _items(tools):
            if not isinstance(spec, dict) or set(spec) - {
                "access",
                "arguments",
                "reject_extra",
                "manifest_sha256",
            }:
                raise ValueError("Invalid tool control")
            if spec.get("access") not in ("read_only", "mutating"):
                raise ValueError("Expected read_only or mutating tool access")
            if "manifest_sha256" in spec and (
                not isinstance(spec["manifest_sha256"], str)
                or not re.fullmatch("[0-9a-f]{64}", spec["manifest_sha256"])
            ):
                raise ValueError("Expected lowercase SHA-256 digest")
            if type(spec.get("reject_extra", False)) is not bool:
                raise ValueError("Expected boolean reject_extra")
            for _, rule in _items(spec.get("arguments", {})):
                if (
                    not isinstance(rule, dict)
                    or not rule
                    or set(rule) - {"required", "min", "max", "enum"}
                ):
                    raise ValueError("Invalid argument constraint")
                if type(rule.get("required", False)) is not bool:
                    raise ValueError("Expected boolean required")
                if any(
                    key in rule and not _number(rule[key]) for key in ("min", "max")
                ):
                    raise ValueError("Expected finite numeric bounds")
                if "min" in rule and "max" in rule and rule["min"] > rule["max"]:
                    raise ValueError("Inverted argument bounds")
                if "enum" in rule:
                    choices = rule["enum"]
                    if (
                        not isinstance(choices, list)
                        or not choices
                        or not all(
                            type(item) in (bool, str) or _number(item)
                            for item in choices
                        )
                    ):
                        raise ValueError("Expected nonempty scalar choices")
    return deepcopy(controls)


def check_controls(config, server, tool, args, risk, pinned_match, observed_hash):
    spec = config.tool_controls.get(server, {}).get(tool, {})
    if risk == "read_only" and spec.get("access") == "mutating":
        risk = "reversible_write"
    expected = spec.get("manifest_sha256")
    if expected and (not pinned_match or observed_hash != expected):
        return (
            risk,
            "tool_manifest_required",
            "Expected reviewed tool definition has not been confirmed",
        )
    if config.emergency_read_only and (
        not expected
        or spec.get("access") != "read_only"
        or risk != "read_only"
        or not pinned_match
        or classify_tool_mutability(tool) == "mutating"
    ):
        return (
            risk,
            "emergency_read_only",
            "Only explicitly reviewed read-only tools may run",
        )
    rules = spec.get("arguments", {})
    if spec.get("reject_extra") and args.keys() - rules.keys():
        return risk, "unexpected_tool_argument", "Tool received an unapproved argument"
    if rules:
        ok, reason = validate_parameter_constraints(args, rules)
        if not ok:
            return risk, "tool_argument_constraint", reason
    return risk, None, None


class ManifestReview:
    """Maintain discovery evidence per session, independently of the shared pin store.

    A fresh list request or list_changed revokes previously observed digests.
    Preserve the last schema and drift flags as additional restrictions during
    refresh. A continuation must use the cursor from the previous page.
    """

    def __init__(self):
        self.lock = Lock()
        self.generation = 0
        self.pending = None
        self.next_cursor = None
        self.approved = {}
        self.tools = {}
        self.page_names = set()

    def _reset(self):
        self.approved.clear()
        self.page_names.clear()
        self.next_cursor = None
        self.pending = None

    def request(self, msg):
        method = msg.get("method")
        key = msg.get("id")
        if not method or type(key) not in (int, str):
            return
        with self.lock:
            if method == "tools/list":
                self.generation += 1
                if key == self.pending:
                    # Replies could not be attributed to either request.
                    self._reset()
                    return
                params = msg.get("params")
                cursor = params.get("cursor") if isinstance(params, dict) else None
                if not self.next_cursor or cursor != self.next_cursor:
                    self._reset()
                self.next_cursor = None
                self.pending = key
            elif self.pending == key:
                self.pending = None

    def response(self, msg):
        with self.lock:
            if msg.get("method") == "notifications/tools/list_changed":
                self.generation += 1
                self._reset()
            key = msg.get("id")
            if "method" not in msg and type(key) in (int, str) and key == self.pending:
                self.pending = None
                return self.generation
            return None

    def confirm(self, generation, entries, cursor):
        with self.lock:
            if generation is None or self.generation != generation:
                return
            for name, digest, schema, pinned, clean in entries:
                self.tools[name] = (digest, schema, pinned)
                if clean and name not in self.page_names:
                    self.approved[name] = digest
                else:
                    self.approved.pop(name, None)
                self.page_names.add(name)
            self.next_cursor = cursor if isinstance(cursor, str) and cursor else None

    def snapshot(self, name):
        with self.lock:
            digest, schema, pinned = self.tools.get(name, ("", None, True))
            # Keep evidence of actual drift but never present stale approvals
            # in a tool call's audit record or in offline policy replay.
            return self.approved.get(name, "") if pinned else digest, schema, pinned
