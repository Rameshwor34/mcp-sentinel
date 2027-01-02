"""
Official Zero-Dependency Python SDK for MCP Sentinel + Agent Framework Guard Wrappers.

Works with LangChain, LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, and Anthropic SDK
tool-call hooks via `guard_tool_call(...)` and queries the Control Plane via `SentinelClient`.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import re
import time
import urllib.error
import urllib.request
import warnings
from typing import Any, Callable, Dict

from sentinel_core.gateway import SentinelGatewayProcessor
from sentinel_core.export_mask import clean
from sentinel_core.policy_fixtures import MAX_BYTES

ROUTES = {
    "health": "/healthz",
    "enterprise_status": "/api/enterprise/status",
    "compliance_crosswalk": "/api/compliance/crosswalk",
    "ciso_kpi": "/api/ciso/kpi",
    "verify_audit": "/api/audit/verify",
    "events": "/api/events",
}
POST_ROUTES = {"check_policy": "/api/policy/check"}
_reference = ContextVar("sentinel_reference", default=None)
_deadline = ContextVar("sentinel_deadline", default=None)


class ValidationError(ValueError):
    """Invalid SDK data."""


class TransportError(OSError):
    """A transport could not deliver the requested result."""


@contextmanager
def correlation(reference):
    token = _reference.set(reference)
    try:
        yield
    finally:
        _reference.reset(token)


@contextmanager
def deadline(seconds):
    end = time.monotonic() + seconds
    token = _deadline.set(
        min(end, _deadline.get()) if _deadline.get() is not None else end
    )
    try:
        yield
    finally:
        _deadline.reset(token)


@dataclass
class DecisionRecord:
    decision: str
    rule_id: str
    reasons: list[str] = field(default_factory=list)
    risk_class: str = "read_only"
    latency_ms: float = 0.0
    extra: dict = field(default_factory=dict)

    @classmethod
    def parse(cls, data):
        obj = dict(data)
        if obj.get("decision") not in (
            "ALLOW",
            "DENY",
            "REQUIRE_HITL",
        ) or not isinstance(obj.get("rule_id"), str):
            raise ValidationError("invalid policy result")
        reasons = obj.pop("reasons", [])
        if not isinstance(reasons, list) or any(
            not isinstance(x, str) for x in reasons
        ):
            raise ValidationError("expected an array of reasons")
        return cls(
            obj.pop("decision"),
            obj.pop("rule_id"),
            reasons,
            obj.pop("risk_class", "read_only"),
            obj.pop("latency_ms", 0.0),
            obj,
        )

    def to_dict(self):
        return dict(
            self.extra,
            decision=self.decision,
            rule_id=self.rule_id,
            reasons=list(self.reasons),
            risk_class=self.risk_class,
            latency_ms=self.latency_ms,
        )


def decisions(engine, calls):
    for index, call in enumerate(calls):
        yield index, DecisionRecord.parse(engine.evaluate_tool_call(**call).to_dict())


def assert_decision(engine, call, expected):
    actual = next(decisions(engine, [call]))[1]
    if actual.decision != expected:
        raise AssertionError(
            f"expected {expected}, got {actual.decision} ({actual.rule_id})"
        )
    return actual


def read_events(path):
    with Path(path).open(encoding="utf-8-sig") as stream:
        for line_number, line in enumerate(stream, 1):
            try:
                item = json.loads(line)
                if not isinstance(item, dict):
                    raise ValueError
            except ValueError:
                raise ValidationError(
                    f"invalid JSON event on line {line_number}"
                ) from None
            yield item


def compatibility(spec):
    return {
        method: verb in spec["paths"].get(route, {})
        for verb, methods in (("get", ROUTES), ("post", POST_ROUTES))
        for method, route in methods.items()
    }


class MemoryTransport:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []
        self.closed = False

    def __call__(self, path, timeout):
        if self.closed or path not in self.responses:
            raise TransportError("fixture unavailable")
        self.calls.append(path)
        return json.loads(json.dumps(self.responses[path]))

    def close(self):
        self.closed = True


class SentinelClient:
    """Context-managed HTTP client or offline fixture session."""

    def __init__(
        self,
        base_url="http://127.0.0.1:8420",
        bearer_token="",
        timeout=10.0,
        *,
        transport=None,
        before=None,
        after=None,
        record=False,
    ):
        if timeout <= 0:
            raise ValidationError("positive timeout required")
        self.base_url = base_url.rstrip("/")
        self.bearer_token = bearer_token
        self.timeout = timeout
        self.transport = transport
        self.before, self.after = before, after
        self.record = record
        self.fixtures = {}
        self.closed = False

    @classmethod
    def from_config(cls, path, **overrides):
        config = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        if not isinstance(config, dict) or config.keys() - {"base_url", "timeout"}:
            raise ValidationError(
                "only base_url and timeout are supported in local configuration"
            )
        return cls(**{**config, **overrides})

    def __enter__(self):
        if self.closed:
            raise ValidationError("closed session")
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if not self.closed:
            self.closed = True
            if hasattr(self.transport, "close"):
                self.transport.close()

    def __del__(self):
        if getattr(self, "closed", True) is False and hasattr(self.transport, "close"):
            warnings.warn("Unclosed Sentinel transport", ResourceWarning, stacklevel=2)
            self.close()

    def save(self, path):
        with Path(path).open("x", encoding="utf8") as stream:
            json.dump(self.fixtures, stream, indent=2)

    def _get_json(self, path):
        if self.closed:
            raise ValidationError("closed session")
        info = {
            "method": "GET",
            "path": path.partition("?")[0],
            "reference": _reference.get(),
        }
        meta = clean(info)[0]
        if self.before:
            self.before(dict(meta))
        start = time.monotonic()
        end = _deadline.get()
        timeout = min(self.timeout, end - start) if end is not None else self.timeout
        if timeout <= 0:
            raise TransportError("deadline exceeded")
        try:
            if self.transport is not None:
                data = self.transport(path, timeout)
            else:
                req = urllib.request.Request(f"{self.base_url}{path}", method="GET")
                if self.bearer_token:
                    req.add_unredirected_header(
                        "Authorization", f"Bearer {self.bearer_token}"
                    )
                with urllib.request.urlopen(req, timeout=timeout) as response:
                    data = json.loads(response.read().decode("utf8"))
        except urllib.error.HTTPError as exc:
            exc.close()
            raise TransportError(f"HTTP {exc.code}") from None
        except OSError as exc:
            raise TransportError(str(exc)) from exc
        except ValueError as exc:
            raise ValidationError("invalid JSON response") from exc
        if end is not None and time.monotonic() > end:
            raise TransportError("deadline exceeded")
        if not isinstance(data, dict):
            raise ValidationError("response must be an object")
        if self.record:
            self.fixtures[path] = clean(data)[0]
        if self.after:
            self.after(dict(meta, elapsed_seconds=time.monotonic() - start))
        return data

    async def async_call(self, method):
        if method not in ROUTES or method == "events":
            raise ValidationError("expected a single-response method")
        return await asyncio.to_thread(getattr(self, method))

    def events(self, size=100):
        if type(size) is not int or not 1 <= size <= 500:
            raise ValidationError("page size must be within 1..500")
        before = None
        while True:
            path = ROUTES["events"] + "?limit=" + str(size)
            if before is not None:
                path += f"&before={before}"
            page = self._get_json(path)
            if not isinstance(page.get("events"), list):
                raise ValidationError("missing events list")
            cursor = page.get("next_before")
            if cursor is not None and (
                type(cursor) is not int
                or cursor <= 0
                or not page["events"]
                or (before is not None and cursor >= before)
            ):
                raise ValidationError("invalid audit cursor")
            yield from page["events"]
            if cursor is None:
                break
            before = cursor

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

    def check_policy(self, cases: list[dict]) -> Dict[str, Any]:
        """Dry-run policy fixtures once against the local authenticated dashboard.

        Use an HTTP loopback origin and a token from the configured operator file.
        Cases and results are never passed to hooks, fixture recording or proxies.
        """
        if self.closed:
            raise ValidationError("closed session")
        if self.transport is not None:
            raise ValidationError("policy checks require a direct connection")
        origin = re.fullmatch(
            r"http://(?:127\.0\.0\.1|localhost)(?::([1-9][0-9]{0,4}))?", self.base_url
        )
        if not origin or (port := int(origin[1] or 80)) > 65535:
            raise ValidationError("expected an HTTP loopback origin")
        token = self.bearer_token
        if not isinstance(token, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{32,256}", token
        ):
            raise ValidationError("operator token required")
        if not isinstance(cases, list) or not 1 <= len(cases) <= 500:
            raise ValidationError("expected 1 to 500 policy cases")
        try:
            payload = json.dumps(
                cases, allow_nan=False, ensure_ascii=False, separators=(",", ":")
            ).encode()
        except (TypeError, ValueError, RecursionError, OverflowError):
            raise ValidationError("invalid policy cases") from None
        if len(payload) > MAX_BYTES:
            raise ValidationError("policy cases exceed 1 MiB")
        path = POST_ROUTES["check_policy"]
        meta = clean(dict(method="POST", path=path, reference=_reference.get()))[0]
        if self.before:
            self.before(dict(meta))
        start = time.monotonic()
        end = _deadline.get()
        timeout = min(self.timeout, end - start) if end is not None else self.timeout
        if timeout <= 0:
            raise TransportError("deadline exceeded")
        # Pin localhost to the listener address, bypass environment proxy settings
        # and treat every redirect as an error without reading its target.
        conn = HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            conn.request(
                "POST",
                path,
                payload,
                headers={
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            with conn.getresponse() as response:
                if response.status != 200:
                    raise TransportError(f"HTTP {response.status}")
                limit = 8 * MAX_BYTES
                raw = response.read(limit + 1)
                if len(raw) > limit:
                    raise ValidationError("policy result exceeds 8 MiB")
                data = json.loads(raw)
        except (TransportError, ValidationError):
            raise
        except (OSError, HTTPException):
            raise TransportError("local policy check failed") from None
        except (ValueError, RecursionError):
            raise ValidationError("invalid policy response") from None
        finally:
            conn.close()
        if end is not None and time.monotonic() > end:
            raise TransportError("deadline exceeded")
        if (
            not isinstance(data, dict)
            or type(data.get("ok")) is not bool
            or not isinstance(data.get("coverage"), dict)
            or not isinstance(data.get("lint"), list)
            or not isinstance(data.get("results"), list)
            or len(data["results"]) != len(cases)
            or not all(
                isinstance(row, dict)
                and isinstance(case, dict)
                and row.get("id") == case.get("id")
                and row.get("expected") == case.get("expect")
                and row.get("actual") in ("ALLOW", "DENY", "REQUIRE_HITL")
                and type(row.get("ok")) is bool
                and isinstance(row.get("rule_id"), str)
                for row, case in zip(data["results"], cases, strict=True)
            )
        ):
            raise ValidationError("invalid policy response")
        if self.after:
            self.after(dict(meta, elapsed_seconds=time.monotonic() - start))
        return data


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
        raise PermissionError(
            err.get("error", {}).get("message", "Blocked by MCP Sentinel")
        )
    result = executor((fwd or msg)["params"]["arguments"])
    processor.process_server_message(
        {
            "jsonrpc": "2.0",
            "id": call_id,
            "result": {"content": [{"type": "text", "text": str(result)}]},
        }
    )
    return result


def run_example():
    """Run a complete example without network access."""
    fixture = MemoryTransport(
        {
            "/healthz": {"status": "ok", "service": "fixture"},
            "/api/events?limit=1": {"events": [{"seq": 2}], "next_before": 2},
            "/api/events?limit=1&before=2": {"events": [{"seq": 1}]},
        }
    )
    with (
        SentinelClient(transport=fixture) as client,
        correlation("example"),
        deadline(5),
    ):
        return {"health": client.health(), "events": list(client.events(1))}


if __name__ == "__main__":
    print(json.dumps(run_example(), indent=2))
