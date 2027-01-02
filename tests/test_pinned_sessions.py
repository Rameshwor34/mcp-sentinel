"""Live stdio lifecycle, version and cancellation checks."""

import json
import os
import subprocess
import sys
from threading import Timer

import pytest

from sentinel_core.audit import AuditLedger
from sentinel_core.handshake import version_pin

PIN = "2025-06-18"
SERVER = """import json,sys
version,mode=sys.argv[1:]
def send(**kw):
    print(json.dumps(dict(jsonrpc="2.0",**kw)),flush=True)
for line in sys.stdin:
    msg=json.loads(line)
    method=msg.get("method")
    if method=="initialize":
        send(id=msg["id"],result=dict(protocolVersion=version,capabilities={}))
    elif method=="notifications/initialized":
        continue
    elif method=="notifications/cancelled":
        if mode=="cooperate":
            send(id=msg["params"]["requestId"],result={"late":True})
    elif method=="tools/call" and mode!="normal":
        send(method="notifications/progress",params={"progressToken":"test","progress":1})
    elif "id" in msg:
        send(id=msg["id"],result={"ok":True})
"""


def session(folder, supervised, version, mode="normal"):
    args = [
        sys.executable,
        "-m",
        "cli.main",
        "proxy",
        "--server-id",
        "sample",
        "--protocol-version",
        PIN,
    ]
    report = folder / "log"
    if supervised:
        cfg = folder / "cfg"
        cfg.write_text(
            json.dumps(
                dict(
                    runtime_ms=9000,
                    risk_timeouts_ms={"reversible_write": 150},
                    cancel_grace_ms=450,
                )
            )
        )
        args.extend(["--lifecycle", str(report), "--supervision", str(cfg)])
    return subprocess.Popen(
        args + ["--", sys.executable, "-u", "-c", SERVER, version, mode],
        env=dict(os.environ, MCP_SENTINEL_DB=str(folder / "audit.db")),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def write(proc, method, ident=None, **params):
    packet = dict(jsonrpc="2.0", method=method, params=params)
    if ident is not None:
        packet["id"] = ident
    print(json.dumps(packet), file=proc.stdin, flush=True)


def read(proc):
    return json.loads(proc.stdout.readline())


@pytest.mark.parametrize("supervised", [False, True])
@pytest.mark.parametrize("version", [PIN, "2024-11-05"])
def test_version_negotiation(tmp_path, supervised, version):
    with session(tmp_path, supervised, version) as proc:
        timer = Timer(12, proc.kill)
        timer.start()
        try:
            write(proc, "initialize", 0, protocolVersion="2024-11-05")
            assert read(proc)["error"]["data"]["rule_id"] == "client_version_mismatch"
            write(proc, "initialize", 1, protocolVersion=PIN)
            reply = read(proc)
            if version == PIN:
                assert reply["result"]["protocolVersion"] == version
            else:
                assert reply["error"]["data"]["rule_id"] == "server_version_mismatch"
            write(proc, "resources/read", 2, uri="file:///notes")
            assert read(proc)["error"]["data"]["rule_id"] == "handshake_required"
            write(proc, "notifications/initialized")
            write(proc, "resources/read", 3, uri="file:///notes")
            assert ("result" in read(proc)) == (version == PIN)
            write(proc, "initialize", 4, protocolVersion=PIN)
            assert read(proc)["error"]["data"]["rule_id"] == "initialization_repeated"
            out, err = proc.communicate(timeout=5)
            assert proc.returncode == 0 and not out, err
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
    rows = AuditLedger(tmp_path / "audit.db").list_events()
    assert any(r["rule_id"] == "protocol_version_pinned" for r in rows) == (
        version == PIN
    )
    if supervised:
        events = [
            json.loads(line)["event"]
            for line in (tmp_path / "log").read_text().splitlines()
        ]
        assert events.count("ready") == int(version == PIN)


@pytest.mark.parametrize("mode", ["cooperate", "ignore"])
def test_runtime_budget(tmp_path, mode):
    with session(tmp_path, True, PIN, mode) as proc:
        timer = Timer(12, proc.kill)
        timer.start()
        try:
            write(proc, "initialize", 1, protocolVersion=PIN)
            assert "result" in read(proc)
            write(proc, "notifications/initialized")
            write(proc, "tools/call", 2, name="write_file", arguments={})
            assert read(proc)["method"] == "notifications/progress"
            reply = read(proc)
            assert reply["id"] == 2 and "Outcome unknown" in reply["error"]["message"]
            if mode == "cooperate":
                write(proc, "ping", 3)
                assert read(proc)["id"] == 3
            out, err = proc.communicate(timeout=4)
            assert not out, err
            assert proc.returncode == (0 if mode == "cooperate" else 2)
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
    events = [
        json.loads(line)["event"]
        for line in (tmp_path / "log").read_text().splitlines()
    ]
    assert events.count("execution_timeout") == 1
    assert (
        "cancellation_timeout" if mode == "ignore" else "late_response_discarded"
    ) in events


def test_invalid_version():
    for value in ["latest", "20250230", "2025-02-30", "20250101"]:
        with pytest.raises(ValueError):
            version_pin(value)


def test_handshake_request_ids():
    from sentinel_core.handshake import Handshake

    guard = Handshake(PIN)
    assert (
        guard.client(dict(id=0, method="initialize", params={"protocolVersion": PIN}))
        is None
    )
    assert guard.client(dict(id=0, method="ping")) == "handshake_required"
    assert guard.client(dict(id=1, method="ping")) is None
    assert guard.server(dict(id=1, result={})) is None
    assert (
        guard.server(dict(id=2, result={"capabilities": {}, "protocolVersion": PIN}))
        == "unexpected_initialize_result"
    )
    assert guard.server(dict(id=0, result={})) == "server_version_mismatch"
    assert (
        guard.client(dict(method="notifications/initialized"))
        == "unexpected_initialization_notice"
    )
