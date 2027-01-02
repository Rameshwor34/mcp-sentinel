import json
import os
import subprocess
import sys

from threading import Timer

import pytest

from cli.main import main
from sentinel_core.audit import AuditLedger


@pytest.mark.parametrize("supervised", [False, True])
def test_live_allowlist(tmp_path, supervised):
    path = tmp_path / "policy"
    path.write_text(
        json.dumps(
            {"default_allow_tools": False, "allowed_tools": ["notes::list_notes"]}
        )
    )
    file = tmp_path / "seen"
    db = tmp_path / "audit.db"
    echo = """import sys,json
with open(sys.argv[1],"a") as seen:
 for line in sys.stdin:
    message=json.loads(line)
    if message["method"]=="initialize":
        print(json.dumps({"jsonrpc":"2.0","id":0,"result":{"capabilities":{"tools":{}}}}),flush=True)
        continue
    print(message["params"]["name"],file=seen,flush=True)
    print(json.dumps({"jsonrpc":"2.0","id":message["id"],"result":{"content":[]}}),flush=True)
"""
    cmd = [
        sys.executable,
        "-m",
        "cli.main",
        "proxy",
        "--server-id",
        "notes",
        "--policy-file",
        str(path),
    ]
    if supervised:
        cmd.extend(["--lifecycle", str(tmp_path / "log")])
    data = "".join(
        json.dumps(
            dict(
                jsonrpc="2.0",
                id=i,
                method="tools/call",
                params=dict(name=name, arguments={}),
            )
        )
        + "\n"
        for i, name in enumerate(["list_notes", "other"], 1)
    )
    with subprocess.Popen(
        cmd + ["--", sys.executable, "-u", "-c", echo, str(file)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=dict(os.environ, MCP_SENTINEL_DB=str(db)),
    ) as process:
        watchdog = Timer(12, process.kill)
        watchdog.start()
        try:
            print(
                json.dumps(dict(jsonrpc="2.0", method="initialize", id=0, params={})),
                file=process.stdin,
                flush=True,
            )
            assert json.loads(process.stdout.readline())["id"] == 0
            stdout, stderr = process.communicate(data, timeout=10)
        finally:
            watchdog.cancel()
            if process.poll() is None:
                process.kill()
        assert process.returncode == 0, stderr
    responses = {r["id"]: r for r in map(json.loads, stdout.splitlines())}
    assert "result" in responses[1] and "error" in responses[2]
    assert file.read_text().splitlines() == ["list_notes"]
    ledger = AuditLedger(db)
    assert ledger.verify_chain().valid
    assert {r["rule_id"] for r in ledger.list_events()} == {
        "policy_allow",
        "default_deny_unlisted_tool",
    }


@pytest.mark.parametrize(
    "data",
    [
        "{}",
        '{"default_allow_tools":false,"default_allow_tools":true}',
        '{"default_allow_tools":"false"}',
        '{"default_allow_tools":false,"allowed_tools":"test"}',
        '{"default_allow_tools":true,"max_order_usd":NaN}',
        '{"default_allow_tools":true,"unknown":false}',
    ],
)
def test_refuse_bad_policy(tmp_path, data):
    path = tmp_path / "policy"
    path.write_text(data)
    assert (
        main(
            [
                "proxy",
                "--preflight",
                "--server-id",
                "x",
                "--policy-file",
                str(path),
                "--",
                sys.executable,
            ]
        )
        == 2
    )
