"""Exercise the public read-only example with real, local JSON-RPC peers."""

import json
import os
import subprocess
import sys
from contextlib import contextmanager
from threading import Timer

import pytest

from sentinel_core.audit import AuditLedger
from tools.site_model import freeze_example, manifest_examples


SERVER = """
import json, sys
tools = json.loads(sys.argv[1])

def emit(**fields):
    print(json.dumps(dict(jsonrpc="2.0", **fields)), flush=True)

for line in sys.stdin:
    request = json.loads(line)
    method = request["method"]
    if method == "notifications/initialized":
        continue
    if method == "notifications/cancelled":
        emit(id=request["params"]["requestId"], result={"late":True})
        continue
    key = request["id"]
    if method == "initialize":
        emit(id=key, result={"capabilities":{"tools":{"listChanged":True}}})
    elif method == "tools/list":
        if key == "mismatch":
            emit(id="unrelated", result={"tools":tools})
            emit(id=key, result={"tools":[]})
        else:
            emit(id=key, result={"tools":tools})
    elif method == "tools/call":
        with open(sys.argv[2], "a", encoding="utf8") as log:
            print(key, file=log)
        if key == "rpc-error":
            emit(id=key, error={"code":-32602, "message":"private marker",
                "data":{"private marker":["internal"]}}, extra="private marker")
            continue
        if key == "tool-error":
            emit(id=key, result={"isError":True, "structuredContent":{"debug":"private marker"},
                "content":[{"type":"text","text":"private marker"}]}, extra="private marker")
            continue
        if request["params"]["name"] == "record":
            continue
        emit(id=key, result={"content":[{"type":"text","text":"ok"}]})
        if request["params"]["name"] == "write_document":
            emit(method="notifications/tools/list_changed")
"""


@contextmanager
def session(tmp_path, supervised, settings=None):
    policy = tmp_path / "policy.json"
    profile = freeze_example()["profile"]
    policy.write_text(json.dumps(profile))
    db = tmp_path / "ledger.db"
    delivered = tmp_path / "calls.txt"
    reader = manifest_examples()[0]
    tools = [
        dict(
            name="read_document",
            description=reader["description"],
            inputSchema=reader["schema"],
        ),
        dict(name="write_document", inputSchema=reader["schema"]),
    ]
    cmd = [
        sys.executable,
        "-m",
        "cli.main",
        "proxy",
        "--server-id",
        "docs",
        "--policy-file",
        str(policy),
        "--reload-policy",
        "--clean-env",
        "--metadata-only",
    ]
    if supervised:
        cmd += ["--lifecycle", str(tmp_path / "lifecycle.jsonl")]
    if settings:
        cfg = tmp_path / "settings.json"
        cfg.write_text(json.dumps(settings))
        cmd += ["--supervision", str(cfg)]
    cmd += ["--", sys.executable, "-u", "-c", SERVER, json.dumps(tools), str(delivered)]

    with subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=dict(os.environ, MCP_SENTINEL_DB=str(db)),
    ) as proc:

        def receive():
            raw = proc.stdout.readline()
            assert raw, "Proxy closed its output before replying"
            return json.loads(raw)

        def rpc(key, method, **params):
            msg = dict(jsonrpc="2.0", id=key, method=method, params=params)
            print(json.dumps(msg), file=proc.stdin, flush=True)
            reply = receive()
            if key == "mismatch" and reply.get("id") == "unrelated":
                reply = receive()
            assert reply["id"] == key
            return reply

        deadline = Timer(20, proc.kill)
        deadline.start()
        try:
            assert "result" in rpc(1, "initialize")
            print(
                json.dumps(dict(jsonrpc="2.0", method="notifications/initialized")),
                file=proc.stdin,
                flush=True,
            )
            yield rpc, receive, policy
            out, err = proc.communicate(timeout=8)
            assert proc.returncode == 0, err
            assert not out
        finally:
            deadline.cancel()
            if proc.poll() is None:
                proc.kill()

    ledger = AuditLedger(db)
    assert ledger.verify_chain().valid
    assert all(row["args_redacted"] == {} for row in ledger.list_events())


@pytest.mark.parametrize("supervised", [False, True], ids=["ordinary", "supervised"])
def test_freeze_stdio(tmp_path, supervised):
    """Reload the policy on one live session and check actual upstream delivery."""
    with session(tmp_path, supervised) as (rpc, receive, policy):

        def call(key, name="read_document", path="notes.md", **extra):
            response = rpc(
                key, "tools/call", name=name, arguments=dict(path=path, **extra)
            )
            if "error" in response:
                return response["error"]["data"]["rule_id"]
            return response["result"]["content"][0]["text"]

        profile = json.loads(policy.read_text())
        assert call(2) == "tool_manifest_required"
        assert not rpc("mismatch", "tools/list")["result"]["tools"]
        assert call(3) == "tool_manifest_required"
        assert len(rpc(4, "tools/list")["result"]["tools"]) == 2
        assert call(5) == "ok"
        assert call(6, path="payroll.csv") == "tool_argument_constraint"
        assert call(7, workspace="other") == "unexpected_tool_argument"
        assert call(8, "unknown") == "default_deny_unlisted_tool"
        assert call(9, "write_document") == "emergency_read_only"
        policy.write_text("{")
        assert call(10) == "policy_unavailable"
        policy.write_text(json.dumps({**profile, "emergency_read_only": False}))
        assert call(11, "write_document") == "ok"
        assert receive()["method"] == "notifications/tools/list_changed"
        policy.write_text(json.dumps(profile))
        assert call(12) == "tool_manifest_required"
        assert len(rpc(13, "tools/list")["result"]["tools"]) == 2
        assert call(14) == "ok"
        assert call(15, "write_document") == "emergency_read_only"

    assert (tmp_path / "calls.txt").read_text().splitlines() == ["5", "11", "14"]


def test_declared_write_timeout(tmp_path):
    """The reloaded access classification also sets the supervisor's deadline."""
    settings = dict(runtime_ms=2000, risk_timeouts_ms={"reversible_write": 150})
    with session(tmp_path, True, settings) as (rpc, _, policy):
        policy.write_text(
            json.dumps(
                {
                    "default_allow_tools": False,
                    "allowed_tools": ["docs::record"],
                    "tool_controls": {"docs": {"record": {"access": "mutating"}}},
                }
            )
        )
        response = rpc(2, "tools/call", name="record", arguments={})
        assert "Outcome unknown" in response["error"]["message"]

    assert (tmp_path / "calls.txt").read_text().splitlines() == ["2"]
    events = [
        json.loads(line)
        for line in (tmp_path / "lifecycle.jsonl").read_text().splitlines()
    ]
    assert [e["risk"] for e in events if e["event"] == "execution_timeout"] == [
        "reversible_write"
    ]
    assert any(e["event"] == "late_response_discarded" for e in events)


@pytest.mark.parametrize("supervised", [False, True])
def test_failure_diagnostics(tmp_path, supervised):
    with session(tmp_path, supervised) as (rpc, _, _policy):
        rpc(2, "tools/list")
        params = dict(name="read_document", arguments={"path": "notes.md"})
        failure = rpc("rpc-error", "tools/call", **params)
        tool = rpc("tool-error", "tools/call", **params)
        assert "private marker" not in json.dumps([failure, tool])
        assert failure["error"]["code"] == -32602
        assert failure["error"]["message"] == "Upstream rejected the parameters"
        assert failure["error"]["data"]["rule_id"] == "upstream_diagnostics_blocked"
        assert tool["result"]["isError"] is True
        assert "structuredContent" not in tool["result"]
        assert rpc(4, "tools/call", **params)["result"]["content"][0]["text"] == "ok"
    rows = AuditLedger(tmp_path / "ledger.db").list_events()
    assert "private marker" not in json.dumps(rows)
    ids = {row["event_id"] for row in rows if row["rule_id"] == "upstream_diagnostics_blocked"}
    assert len(ids) == 2
    assert failure["error"]["data"]["event_id"] in ids
    assert tool["result"]["content"][0]["text"].split()[-1] in ids
