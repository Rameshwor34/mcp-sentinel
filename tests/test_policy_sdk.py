"""Exercise one-shot local policy checks through the public Python SDK."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Thread

import pytest

from sdks.python import mcp_sentinel_sdk as sdk
from sentinel_core.policy import PolicyEngine
from sentinel_core.server import OPENAPI_SPEC, SentinelAPIHandler

TOKEN = "local-test-" + "x" * 32
OP = json.loads(OPENAPI_SPEC.read_text(encoding="utf8"))["paths"]["/api/policy/check"][
    "post"
]
CASES = OP["requestBody"]["content"]["application/json"]["example"]
REPORT = OP["responses"]["200"]["content"]["application/json"]["example"]


@contextmanager
def serve(tmp_path, handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as http:
        http.token_file = tmp_path / "operator"
        http.token_file.write_text(TOKEN)
        http.policy_engine = PolicyEngine()
        thread = Thread(target=http.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{http.server_port}"
        finally:
            http.shutdown()
            thread.join()


def test_check_policy_loopback(tmp_path, monkeypatch):
    for key in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(key, "http://127.0.0.1:1")
    for key in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(key, "")
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "unused.db"))
    log = []
    with serve(tmp_path, SentinelAPIHandler) as origin:
        with sdk.SentinelClient(
            origin, TOKEN, record=True, before=log.append, after=log.append
        ) as client:
            assert client.check_policy(CASES) == REPORT
            failed = client.check_policy([dict(CASES[0], expect="DENY")])
            assert not failed["ok"] and failed["results"][0]["actual"] == "ALLOW"
            with sdk.deadline(0), pytest.raises(sdk.TransportError, match="deadline"):
                client.check_policy(CASES)
            with pytest.raises(sdk.TransportError, match="400"):
                client.check_policy([CASES[0], CASES[0]])
            assert client.fixtures == {}
        with pytest.raises(sdk.ValidationError, match="closed"):
            client.check_policy(CASES)
        with sdk.SentinelClient(
            origin.replace("127.0.0.1", "localhost"), "z" * 40
        ) as bad:
            with pytest.raises(sdk.TransportError, match="HTTP 401"):
                bad.check_policy(CASES)
    assert log and all(entry["method"] == "POST" for entry in log)
    assert TOKEN not in str(log) and "notes.md" not in str(log)
    assert not (tmp_path / "unused.db").exists()


def test_check_policy_no_redirect_retry_or_error_echo(tmp_path):
    paths = []

    class LocalHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            paths.append(self.path)
            self.rfile.read(int(self.headers["Content-Length"]))
            status, body = replies.pop(0)
            self.send_response(status)
            if status == 307:
                self.send_header("Location", "/unexpected")
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST

    replies = [
        (307, b""),
        (503, b"notes.md"),
        (200, b"notes.md"),
        (200, b'{"ok":true}'),
    ]
    with (
        serve(tmp_path, LocalHandler) as origin,
        sdk.SentinelClient(origin, TOKEN) as client,
    ):
        for error in [
            sdk.TransportError,
            sdk.TransportError,
            sdk.ValidationError,
            sdk.ValidationError,
        ]:
            with pytest.raises(error) as raised:
                client.check_policy(CASES)
            assert "notes.md" not in str(raised.value) and TOKEN not in str(
                raised.value
            )
    assert paths == ["/api/policy/check"] * 4


def test_check_policy_rejects_unsafe_inputs(monkeypatch):
    def no_connection(*args, **kwargs):
        pytest.fail("invalid input reached transport")

    monkeypatch.setattr(sdk, "HTTPConnection", no_connection)
    for invalid in [
        "https://example.invalid",
        "http://localhost.example.invalid",
        "http://127.0.0.1@example.invalid",
        "http://user@127.0.0.1",
        "http://127.0.0.1:65536",
        "http://localhost/path",
        "http://localhost?url=demo",
    ]:
        with (
            sdk.SentinelClient(invalid, TOKEN) as client,
            pytest.raises(sdk.ValidationError),
        ):
            client.check_policy(CASES)
    for token in ("", "a" * 31, TOKEN + "\r\n"):
        with (
            sdk.SentinelClient(bearer_token=token) as client,
            pytest.raises(sdk.ValidationError),
        ):
            client.check_policy(CASES)
    with sdk.SentinelClient(bearer_token=TOKEN) as client:
        for cases in (
            [],
            CASES * 251,
            [{"v": float("nan")}],
            [{"v": "x" * (1024 * 1024)}],
        ):
            with pytest.raises(sdk.ValidationError):
                client.check_policy(cases)
    with sdk.SentinelClient(
        transport=sdk.MemoryTransport({}), bearer_token=TOKEN
    ) as client:
        with pytest.raises(sdk.ValidationError, match="direct connection"):
            client.check_policy(CASES)
