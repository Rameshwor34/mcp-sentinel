import json
import os
import subprocess
import sys
import threading

import pytest

from cli.main import main
from sentinel_core.audit import AuditLedger
from sentinel_core.gateway import SentinelGatewayProcessor
from sentinel_core.policy import ReloadingPolicy


def request(tool="notes"):
    return dict(
        jsonrpc="2.0",
        method="tools/call",
        id=42,
        params=dict(name=tool, arguments=dict(note="private-marker")),
    )


def test_reload_and_minimize(tmp_path, monkeypatch):
    db = tmp_path / "ledger"
    monkeypatch.setenv("MCP_SENTINEL_DB", str(db))
    path = tmp_path / "policy.json"
    path.write_text('{"default_allow_tools":true}')
    proxy = SentinelGatewayProcessor(
        "example", policy=ReloadingPolicy(path), metadata_only=True
    )
    assert proxy.process_client_message(request())[0] == request()
    path.write_text('{"default_allow_tools":false}')
    assert proxy.process_client_message(request())[0] is None
    path.write_text('{"default_allow_tools":true,"default_allow_tools":true}')
    assert (
        proxy.process_client_message(request())[1]["error"]["data"]["rule_id"]
        == "policy_unavailable"
    )
    path.unlink()
    assert proxy.process_client_message(request())[0] is None
    path.write_text('{"default_allow_tools":true}')
    assert proxy.process_client_message(request())[0] == request()
    ledger = AuditLedger(db)
    assert ledger.verify_chain().valid
    assert len(ledger.list_events()) == 5
    assert all(
        row["args_redacted"] == {} and row["reasons"] == []
        for row in ledger.list_events()
    )
    assert all(
        b"private-marker" not in f.read_bytes() for f in tmp_path.glob("ledger*")
    )


@pytest.mark.parametrize("supervised", [False, True])
def test_child_environment(tmp_path, supervised):
    db = tmp_path / "db"
    policy = tmp_path / "policy"
    policy.write_text('{"default_allow_tools":true}')
    cmd = [
        sys.executable,
        "-m",
        "cli.main",
        "proxy",
        "--server-id",
        "demo",
        "--clean-env",
        "--metadata-only",
        "--pass-env",
        "DEMO_OK",
        "--policy-file",
        str(policy),
        "--reload-policy",
    ]
    if supervised:
        cmd.extend(["--lifecycle", str(tmp_path / "report")])
    code = """import json,sys,os
for line in sys.stdin:
    msg=json.loads(line)
    if msg["method"]=="initialize":
        print(json.dumps(dict(jsonrpc="2.0",id=msg["id"],result=dict(capabilities={}))),flush=True)
        continue
    print(json.dumps(dict(jsonrpc="2.0",id=msg['id'],result=dict(
        value=os.getenv("DEMO_OK"),hidden="DEMO_PRIVATE" not in os.environ,
        note=msg["params"]["arguments"]["note"]))),flush=True)
"""
    with subprocess.Popen(
        cmd + ["--", sys.executable, "-u", "-c", code],
        env=dict(
            os.environ, DEMO_OK="yes", DEMO_PRIVATE="hidden", MCP_SENTINEL_DB=str(db)
        ),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as proc:
        timer = threading.Timer(15, proc.kill)
        timer.start()
        try:
            print(
                json.dumps(dict(jsonrpc="2.0", method="initialize", id=1)),
                file=proc.stdin,
                flush=True,
            )
            assert json.loads(proc.stdout.readline())["id"] == 1
            out, err = proc.communicate(json.dumps(request()) + "\n", timeout=12)
        finally:
            timer.cancel()
    assert proc.returncode == 0, err
    assert json.loads(out)["result"] == dict(
        value="yes", hidden=True, note="private-marker"
    )
    assert AuditLedger(db).list_events()[0]["args_redacted"] == {}


@pytest.mark.parametrize(
    "args",
    [
        ["--pass-env", "DEMO"],
        ["--reload-policy"],
        ["--clean-env", "--pass-env", "MISSING_SENTINEL_DEMO_VARIABLE"],
    ],
)
def test_bad_flags(args):
    assert (
        main(
            ["proxy", "--server-id", "demo", *args, "--preflight", "--", sys.executable]
        )
        == 2
    )


def test_asr_gate(monkeypatch):
    def evaluate(*args, **kwargs):
        return dict(
            attacks=100000,
            confusion_matrix=dict(fn=1),
            metrics=dict(attack_success_rate=0.0),
        )

    monkeypatch.setattr("cli.main.run_evaluation_suite", evaluate)
    for limit, expected in [("nan", 2), ("0", 1), ("0.00001", 0), ("1.2", 2)]:
        assert main(["eval", "--json", "--fail-over-asr", limit]) == expected
