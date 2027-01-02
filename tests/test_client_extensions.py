import asyncio
import gc
from http.server import ThreadingHTTPServer
import json
from threading import Thread

import pytest

from sdks.python import mcp_sentinel_sdk as sdk
from sentinel_core.audit import AuditLedger
from sentinel_core.models import Decision, SecurityEvent
from sentinel_core.policy import PolicyEngine
from sentinel_core.server import OPENAPI_SPEC, SentinelAPIHandler


def test_loopback(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    monkeypatch.setenv("MCP_SENTINEL_DB", str(path))
    ledger = AuditLedger(path)

    def add(i):
        ledger.append(
            SecurityEvent(
                str(i),
                "t",
                "2025-05-01T01:00:00Z",
                "agent",
                "server",
                "demo",
                "tools/call",
                Decision.ALLOW,
                "rule",
                [],
                "",
                True,
                [],
                0,
                {},
                1.5,
            )
        )

    for i in range(4):
        add(i)
    with ThreadingHTTPServer(("127.0.0.1", 0), SentinelAPIHandler) as http:
        thread = Thread(target=http.serve_forever, daemon=True)
        thread.start()
        try:
            with sdk.SentinelClient(f"http://127.0.0.1:{http.server_port}") as client:
                iterator = client.events(2)
                assert next(iterator)["seq"] == 4
                add(4)
                assert [e["seq"] for e in iterator] == [3, 2, 1]
                with pytest.raises(sdk.TransportError, match="400"):
                    client._get_json("/api/events?limit=0")
        finally:
            http.shutdown()
            thread.join(3)


def test_async_and_record(tmp_path):
    fixture = sdk.MemoryTransport(
        {"/healthz": {"status": "ok", "token": "fictional-value"}}
    )
    log = []
    cfg = tmp_path / "config"
    cfg.write_text('{"timeout":2}')
    with sdk.SentinelClient.from_config(
        cfg, transport=fixture, before=log.append, after=log.append, record=True
    ) as client:
        with sdk.correlation("demo"), sdk.deadline(3):
            assert asyncio.run(client.async_call("health"))["status"] == "ok"
            with sdk.deadline(0), pytest.raises(sdk.TransportError):
                client.health()
        assert log[0]["reference"] == "demo"
        assert log[1]["elapsed_seconds"] >= 0
        assert fixture.calls == ["/healthz"]
        client.save(tmp_path / "saved")
        assert "fictional-value" not in (tmp_path / "saved").read_text()
    assert fixture.closed
    with pytest.raises(sdk.ValidationError):
        client.health()


def test_helpers(tmp_path):
    item = sdk.DecisionRecord.parse(
        {"decision": "ALLOW", "rule_id": "r", "future": {"k": 1}}
    )
    assert item.to_dict()["future"] == {"k": 1}
    call = dict(server_id="demo", tool_name="ping", args={}, pinned_match=False)
    engine = PolicyEngine()
    sdk.assert_decision(engine, call, "DENY")
    with pytest.raises(AssertionError):
        sdk.assert_decision(engine, call, "ALLOW")
    assert [i for i, _ in sdk.decisions(engine, [call, call])] == [0, 1]
    file = tmp_path / "events"
    file.write_text('{"id":1}\ninvalid')
    events = sdk.read_events(file)
    assert next(events) == {"id": 1}
    with pytest.raises(sdk.ValidationError):
        next(events)
    assert sdk.compatibility(json.loads(OPENAPI_SPEC.read_text()))["health"]
    assert len(sdk.run_example()["events"]) == 2


def test_bad_cursor_and_leak():
    page = {"events": [{}], "next_before": 2}
    with sdk.SentinelClient(
        transport=sdk.MemoryTransport(
            {"/api/events?limit=1": page, "/api/events?limit=1&before=2": page}
        )
    ) as client:
        with pytest.raises(sdk.ValidationError):
            list(client.events(1))
    transport = sdk.MemoryTransport({})
    with pytest.warns(ResourceWarning, match="Unclosed Sentinel transport"):
        leaked = sdk.SentinelClient(transport=transport)
        del leaked
        gc.collect()
    assert transport.closed
