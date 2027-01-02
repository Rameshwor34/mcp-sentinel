import json
import os
import subprocess
import sys

from sentinel_core import traffic
from cli.main import main

ECHO = """
import sys,json
for line in sys.stdin:
    request=json.loads(line)
    if 'id' in request:
        print(json.dumps(dict(jsonrpc="2.0",id=request["id"],result=dict(capabilities={"tools":{}}))),flush=True)
"""


def run(tmp_path, code, data, config=None, control=None):
    cfg = tmp_path / "options"
    cfg.write_text(json.dumps(config or {}))
    path = tmp_path / "log"
    cmd = [
        sys.executable,
        "-m",
        "cli.main",
        "proxy",
        "--server-id",
        "local",
        "--lifecycle",
        str(path),
        "--supervision",
        str(cfg),
    ]
    if control:
        file = tmp_path / "control"
        file.write_text(json.dumps(control))
        cmd += ["--control", str(file)]
    proc = subprocess.run(
        cmd + ["--", sys.executable, "-u", "-c", code],
        input=data,
        text=True,
        capture_output=True,
        timeout=12,
        env=dict(os.environ, MCP_SENTINEL_DB=str(tmp_path / "temp.db")),
    )
    log = [json.loads(line) for line in path.read_text().splitlines()]
    assert log[-1]["event"] == "exit", proc.stderr
    return proc, log


INIT = json.dumps(dict(jsonrpc="2.0", id=1, method="initialize")) + "\n"


def test_echo_and_report(tmp_path):
    assert (
        main(["proxy", "--preflight", "--server-id", "local", "--", sys.executable])
        == 0
    )
    process, log = run(
        tmp_path,
        'import sys,time\nprint("hidden",file=sys.stderr)\nprint("hidden",file=sys.stderr)\ntime.sleep(.05)\n'
        + ECHO,
        INIT,
        control={"bookmark": "marker"},
    )
    assert process.returncode == 0, process.stderr
    assert json.loads(process.stdout)["id"] == 1
    assert {"spawn", "ready", "drain", "bookmark"} <= {e["event"] for e in log}
    assert "hidden" not in str(log)
    assert log[-1]["diagnostics"][0]["count"] == 2
    assert not log[-1]["unfinished"]
    assert log[-1]["child_pipes_closed"] and log[-1]["host_writer_stopped"]
    assert log[-1]["meaning"] == "clean exit"
    assert all(e["server"] == "local" for e in log)
    assert any(e["event"] == "spawn" and e["pid"] > 0 for e in log)
    assert any(
        e["event"] == "preflight" and "MCP_SENTINEL_DB" in e["inherited"] for e in log
    )
    assert any(e["event"] == "drain" and e["remaining_ms"] >= 0 for e in log)


def test_drain_deadline(tmp_path):
    proc, log = run(tmp_path, "import time;time.sleep(20)", INIT, {"drain_ms": 200})
    assert proc.returncode == 2 and log[-1]["unfinished"] == [1]
    assert any(e["event"] == "drain_timeout" for e in log)


def test_partial_frame(tmp_path):
    proc, log = run(
        tmp_path,
        "import time;print('{',end='',flush=True);time.sleep(20)",
        INIT,
        {"partial_ms": 100},
    )
    assert proc.returncode == 2 and any(e["event"] == "partial_timeout" for e in log)


def test_queue(tmp_path):
    fixture = traffic.fixture()
    fixture["cancel"] = {"4": 90}
    result = traffic.simulate(
        fixture, dict(concurrency=1, starvation_ms=30, slow_ms=50)
    )
    assert result["completed"] == 9
    assert result["slow"] and result["starved"]
    assert {"id": "4", "reason": "cancelled"} in result["rejected"]
    assert result["retry_ms"] == [0, 100, 300]
    limited = traffic.simulate(
        fixture, dict(concurrency=1, queue_bytes=300, per_second=1)
    )
    assert any(r["reason"] == "queue bytes" for r in limited["rejected"])
    assert limited["completed"] < result["completed"]
    assert any(row["replenishes"] for row in limited["timeline"])
    assert main(["capacity", "--example", "--out", str(tmp_path / "load")]) == 0
    assert main(["capacity", str(tmp_path / "load")]) == 0


def test_interactive_deadlines(tmp_path):
    import queue
    from threading import Thread

    for mode in ("idle", "ready", "paused"):
        opts = tmp_path / "limits"
        opts.write_text(
            json.dumps({"idle_ms": 300 if mode == "idle" else 0, "ready_ms": 800})
        )
        if mode == "paused":
            opts.write_text(json.dumps({"idle_ms": 400, "ready_ms": 2500}))
        report = tmp_path / mode
        cmd = [
            sys.executable,
            "-m",
            "cli.main",
            "proxy",
            "--server-id",
            "demo",
            "--lifecycle",
            str(report),
            "--supervision",
            str(opts),
            "--",
            sys.executable,
            "-u",
            "-c",
            ECHO,
        ]
        if mode == "paused":
            control = tmp_path / "control"
            control.write_text('{"mode":"pause"}')
            cmd[cmd.index("--") : cmd.index("--")] = ["--control", str(control)]
        with subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(os.environ, MCP_SENTINEL_DB=str(tmp_path / "queue.db")),
            text=True,
        ) as proc:
            try:
                if mode != "ready":
                    replies = queue.Queue()

                    def read():
                        for line in proc.stdout:
                            replies.put(json.loads(line))

                    reader = Thread(target=read, daemon=True)
                    reader.start()
                    proc.stdin.write(INIT)
                    proc.stdin.flush()
                    assert replies.get(timeout=5)["id"] == 1
                    proc.stdin.write(
                        json.dumps(
                            dict(
                                id=2,
                                jsonrpc="2.0",
                                method="tools/call",
                                params={"name": "ping", "arguments": {}},
                            )
                        )
                        + "\n"
                    )
                    proc.stdin.flush()
                    response = replies.get(timeout=5)
                    assert response["id"] == 2
                    if mode == "paused":
                        assert response["error"]["message"] == "intake paused"
                proc.wait(timeout=6)
                if mode != "ready":
                    reader.join(1)
                    assert not reader.is_alive()
                assert proc.returncode == (0 if mode != "ready" else 2), (
                    proc.stderr.read()
                )
            finally:
                if proc.poll() is None:
                    proc.kill()
        log = [json.loads(line) for line in report.read_text().splitlines()]
        assert ("idle" if mode != "ready" else "readiness_timeout") in {
            r["event"] for r in log
        }
        if mode != "ready":
            assert log[-1]["consumption"] == ({} if mode == "paused" else {"ping": 1})
        assert (
            main(
                [
                    "transcript",
                    str(report),
                    "--playback",
                    str(tmp_path / (mode + ".html")),
                ]
            )
            == 0
        )


def test_pagination_and_minimization():
    from sentinel_core.transcript import analyze, minimize

    def msg(side, **fields):
        return json.dumps(
            {"from": side, "ms": 1, "message": dict(jsonrpc="2.0", **fields)}
        )

    lines = [
        msg("client", method="initialize", id=1),
        msg("server", id=1, result=dict(protocolVersion="1", capabilities={})),
        msg("client", method="notifications/initialized"),
        msg("client", id=2, method="ping"),
        msg("server", id=2, result={}),
        msg("client", id=3, method="tools/list"),
        msg("server", id=3, result=dict(nextCursor="second")),
    ]
    reverse = analyze(
        lines[:3] + [msg("server", id=4, method="sampling/createMessage")]
    )
    assert any("client capability" in f["reason"] for f in reverse["issues"])
    result = analyze(lines)
    assert not result["pages"]["tools/list"]["complete"]
    assert any("capability" in f["reason"] for f in result["issues"])
    assert minimize(lines, 7) == lines[:3] + lines[5:]


def test_restart_window(tmp_path):
    from sentinel_core.transcript import lifecycle

    proc, events = run(
        tmp_path,
        "import sys;sys.exit(1)",
        "",
        {"restarts": 2, "restart_window_ms": 1200},
    )
    assert proc.returncode
    assert sum(e["event"] == "restart" for e in events) == 2
    assert sum(e["event"] == "spawn" for e in events) == 3
    report = lifecycle([json.dumps(e) for e in events])
    assert sum(e["since_previous_ms"] for e in report["timeline"]) == events[-1]["ms"]


def test_stderr_budget(tmp_path):
    code = (
        "import sys,time\nfor i in range(5):print(i,file=sys.stderr)\ntime.sleep(.1)\n"
        + ECHO
    )
    proc, events = run(tmp_path, code, INIT, {"warnings": 2})
    assert proc.returncode == 0 and len(events[-1]["diagnostics"]) == 2


def test_output_backpressure(tmp_path):
    path = tmp_path / "report"
    options = tmp_path / "options"
    options.write_text('{"write_ms":150,"ready_ms":5000}')
    code = """import json,time
print(json.dumps({"jsonrpc":"2.0","method":"notifications/message","params":{"data":"x"*500000}}),flush=True)
time.sleep(3)"""
    cmd = [
        sys.executable,
        "-m",
        "cli.main",
        "proxy",
        "--server-id",
        "demo",
        "--lifecycle",
        str(path),
        "--supervision",
        str(options),
        "--",
        sys.executable,
        "-u",
        "-c",
        code,
    ]
    with subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(os.environ, MCP_SENTINEL_DB=str(tmp_path / "events")),
    ) as proc:
        try:
            assert proc.wait(timeout=8) == 2
        finally:
            if proc.poll() is None:
                proc.kill()
    assert any(
        row["event"] == "slow_consumer" and row["side"] == "host"
        for row in map(json.loads, path.read_text().splitlines())
    )


def test_scheduler_limits():
    def job(id, session="a", tool="read", interactive=False):
        return traffic.Job(id, session, tool, 0, 20, 10, 100, interactive)

    s = traffic.Scheduler(
        {"concurrency": 4, "tools": {"read": 1}, "reserve": 1, "quiet_hours": [8]}
    )
    for request in [
        job("1"),
        job("2"),
        job("3", "b", "approve", True),
        job("4", "c", "fetch"),
        job("5", "a", "write"),
    ]:
        s.submit(request)
    assert s.take(0, 8).id == "1"
    assert s.take(1, 8).id == "3"
    assert s.take(2, 8) is None
    assert s.status(4)["waiting"]["2"] == 4
    assert s.take(5, 9).id == "4"
    assert s.take(6, 9) is None
    del s.running["4"]
    assert s.take(7, 9).id == "5"
    assert s.take(101, 9) is None and s.rejections == [dict(id="2", reason="deadline")]
    spec = traffic.fixture()
    spec["idempotent"] = ["read"]
    a, b = [traffic.simulate(spec, cfg) for cfg in spec["policies"].values()]
    assert a["throughput"] != b["throughput"] and a["bursts"][0]["bar"] == "#" * 10
    assert a["backoff"][2]["delay_ms"] == 200 and a["backoff"][2]["bar"] == "##"
    assert a["retry_eligibility"]["read"] == "declared idempotent"
    assert all(r["remaining"] == 2000 - r["start"] for r in a["starts"])
