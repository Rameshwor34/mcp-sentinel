"""Fictional connector exercises. The only possible peer is a new loopback listener."""

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, closing
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
from threading import Lock, Thread
import time

from .enterprise_connectors import HttpResult, SignedWebhookDispatcher
from .enterprise_siem_hitl import sign_webhook_payload

KEY = b"sentinel-local-fictional-event"


FORMATS = ("generic", "splunk", "datadog", "pagerduty", "slack", "teams")


def payload(profile, body, key):
    from . import enterprise_siem_hitl as formats

    if profile == "generic":
        return body
    if profile == "splunk":
        return formats.format_splunk_hec(dict(body, ts=1767225600), index="fictional")
    if profile == "datadog":
        return [formats.format_datadog_log(body, env="fictional")]
    tool = str(body.get("operation", "example"))
    if profile == "pagerduty":
        return formats.format_pagerduty_event(
            "fictional", tool + " / " + str(body.get("outcome", "unknown"))
        )
    if profile == "slack":
        return formats.build_slack_approval_card(key, tool, "demo", "[masked]", 0.5)
    if profile == "teams":
        return formats.build_teams_adaptive_card(key, tool, "demo", 0.5)
    raise ValueError("unknown connector template")


def shape(value):
    if isinstance(value, dict):
        return {k: shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [shape(v) for v in value]
    return type(value).__name__


def fixture(profile="generic"):
    return dict(
        profile=profile,
        events=[
            dict(id="a", tool="lookup", decision="ALLOW"),
            dict(id="b", tool="write", decision="DENY"),
        ],
        mapping={"event_id": "id", "operation": "tool", "outcome": "decision"},
        required=["event_id", "operation", "outcome"],
        responses={"a": [503, 200], "b": ["disconnect", 200]},
        expected_headers={"content-type": "application/json", "signature": "valid"},
        batch_size=1,
        attempts=3,
        backoff_ms=5,
        period_ms=100,
        delay_ms=0,
        workers=2,
        destinations=["local-audit", "local-alerts"],
    )


def plan(spec):
    size = spec.get("batch_size", 1)
    attempts = spec.get("attempts", 3)
    delay = spec.get("delay_ms", 0)
    backoff = spec.get("backoff_ms", 10)
    workers = spec.get("workers", 1)
    if not (
        type(size) is int
        and size >= 1
        and type(attempts) is int
        and 1 <= attempts <= 10
        and type(workers) is int
        and 1 <= workers <= 16
        and 0 <= delay <= 1000
        and 0 <= backoff <= 1000
    ):
        raise ValueError("invalid local schedule")
    timeline = [0]
    for i in range(attempts - 1):
        timeline.append(timeline[-1] + delay + backoff * 2**i)
    outbox = {}
    missing = {}
    contracts = {}
    for ev in spec["events"]:
        key = ev["id"]
        if key in outbox or not isinstance(key, str) or not key:
            raise ValueError("invalid fixture ID")
        body = {dst: ev[src] for dst, src in spec["mapping"].items() if src in ev}
        absent = sorted(set(spec.get("required", [])) - body.keys())
        if absent:
            missing[key] = absent
        outbox[key] = payload(spec.get("profile", "generic"), body, key)
        contracts[key] = shape(outbox[key])
    keys = list(outbox)
    return dict(
        outbox=outbox,
        missing=missing,
        contracts=contracts,
        batches=[keys[i : i + size] for i in range(0, len(keys), size)],
        starts_ms=timeline,
        attempt_budget=sum(t <= spec.get("period_ms", 60000) for t in timeline),
        routes=["outbox -> " + d for d in spec.get("destinations", [])],
    )


@contextmanager
def receiver(spec, log):
    counts = Counter()
    lock = Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers["Content-Length"])
            if not 0 < length <= 1048576:
                self.send_error(413)
                return
            body = self.rfile.read(length)
            signed = sign_webhook_payload(body, KEY)
            if self.headers.get("X-MCP-Sentinel-Signature") != signed:
                self.send_error(403)
                return
            message = json.loads(body)
            key = message["fixture"]
            headers = {
                "content-type": self.headers.get("Content-Type"),
                "signature": "valid",
            }
            mismatches = sorted(
                k
                for k, v in spec.get("expected_headers", {}).items()
                if headers.get(k) != v
            )
            with lock:
                index = counts[key]
                counts[key] += 1
                script = spec.get("responses", {}).get(key, [])
                status = script[index] if index < len(script) else 200
                log.append(
                    dict(
                        id=key,
                        attempt=index + 1,
                        status=status,
                        header_differences=mismatches,
                    )
                )
            time.sleep(spec.get("delay_ms", 0) / 1000)
            if status == "disconnect":
                self.close_connection = True
                return
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as http:
        http.daemon_threads = False
        thread = Thread(
            target=http.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        thread.start()
        try:
            yield http.server_port
        finally:
            http.shutdown()
            thread.join(2)


def exercise(spec, *, send=False, previous=None, select=()):
    result = plan(spec)
    if previous:
        old, new = previous["contracts"], result["contracts"]
        result["contract_changes"] = sorted(
            k for k in old.keys() | new.keys() if old.get(k) != new.get(k)
        )
    ids = list(result["outbox"])
    if select:
        if set(select) - set(ids):
            raise ValueError("unknown selected fixture")
        ids = [k for k in ids if k in select]
    result["selected"] = ids
    if not send:
        return result
    if result["missing"]:
        raise ValueError("missing required values")
    for script in spec.get("responses", {}).values():
        if not isinstance(script, list) or any(
            s != "disconnect" and (type(s) is not int or not 200 <= s < 600)
            for s in script
        ):
            raise ValueError("invalid response sequence")
    log = []
    with receiver(spec, log) as port:

        def post(url, method, headers, data, timeout):
            with closing(HTTPConnection("127.0.0.1", port, timeout=timeout)) as conn:
                try:
                    conn.request(method, "/fixture", body=data, headers=headers)
                    response = conn.getresponse()
                    response.read()
                    return HttpResult(
                        200 <= response.status < 300, response.status, "", {}
                    )
                except (OSError, HTTPException):
                    return HttpResult(False, 0, "", {}, error="interrupted")

        def deliver(key):
            dispatcher = SignedWebhookDispatcher(
                KEY,
                max_retries=spec.get("attempts", 3),
                base_backoff_sec=spec.get("backoff_ms", 10) / 1000,
                transport=post,
            )
            ok, n = dispatcher.dispatch(
                "loopback", {"fixture": key, "message": result["outbox"][key]}
            )
            return dict(id=key, delivered=ok, attempts=n)

        with ThreadPoolExecutor(max_workers=spec.get("workers", 1)) as workers:
            deliveries = list(workers.map(deliver, ids))
    with closing(socket.socket()) as probe:
        probe.settimeout(0.2)
        result["listener_closed"] = probe.connect_ex(("127.0.0.1", port)) != 0
    attempts = Counter(row["id"] for row in log)
    dead = defaultdict(list)
    for row in deliveries:
        if not row["delivered"]:
            reason = next(
                (str(r["status"]) for r in reversed(log) if r["id"] == row["id"]),
                "no response",
            )
            dead[reason].append(row["id"])
    order = [
        r["id"] for r in log if r["status"] != "disconnect" and 200 <= r["status"] < 300
    ]
    result.update(
        deliveries=deliveries,
        received=log,
        dead_letters=dead,
        duplicate_attempts={k: n - 1 for k, n in attempts.items() if n > 1},
        success_order=order,
        order_matches=order == spec.get("expected_order", order),
    )
    return result
