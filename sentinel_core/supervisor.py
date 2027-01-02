"""Opt-in supervised stdio gateway with fail-closed, bounded ingress."""

from collections import deque
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import threading
import time

from .enterprise_protocol import decode_frame
from .dlp import DEFAULT
from .gateway import SentinelGatewayProcessor
from .traffic import Scheduler, Job


def preflight(command, child_env=None):
    return dict(
        executable=bool(command and shutil.which(command[0])),
        cwd=Path.cwd().is_dir(),
        inherited=sorted(os.environ if child_env is None else child_env),
    )


def explain(code):
    return {
        0: "clean exit",
        1: "application error",
        2: "usage or startup failure",
        126: "not executable",
        127: "command not found",
        130: "interrupted",
    }.get(code, "terminated by signal" if code < 0 else "child failure")


def watch(stream, side, events, maximum):
    """Use OS reads so a partially written newline frame does not block the control loop."""
    buf = bytearray()
    try:
        while True:
            chunk = os.read(stream.fileno(), 8192)
            if not chunk:
                break
            for i, part in enumerate(chunk.split(b"\n")):
                if i:
                    if buf.strip():
                        events.put((side, bytes(buf)))
                    buf.clear()
                    events.put((side + "-end", None))
                if part:
                    if not buf:
                        events.put((side + "-start", None))
                    buf.extend(part)
                    if len(buf) > maximum:
                        events.put(("overflow", side))
                        return
    except (OSError, ValueError):
        pass
    finally:
        events.put((side + "-closed", bool(buf)))


def run(
    server,
    agent,
    command,
    settings,
    report,
    control=None,
    *,
    policy=None,
    child_env=None,
    metadata_only=False,
    protocol_version=None,
    redactor=DEFAULT,
    launch_guard=None,
):
    start = time.monotonic()

    def ms():
        return int((time.monotonic() - start) * 1000)

    def emit(kind, **values):
        report.write(
            json.dumps(dict(ms=ms(), event=kind, server=server, **values)) + "\n"
        )
        report.flush()

    replies = queue.Queue(maxsize=32)
    host_failed = threading.Event()
    host_start = None

    def host_writer():
        nonlocal host_start
        try:
            while True:
                packet = replies.get()
                if packet is None:
                    return
                host_start = ms()
                view = memoryview(packet)
                while view:
                    size = os.write(sys.stdout.fileno(), view)
                    if not size:
                        raise BrokenPipeError
                    view = view[size:]
                host_start = None
        except (OSError, ValueError):
            host_failed.set()

    def reply(message):
        try:
            replies.put_nowait(json.dumps(message).encode() + b"\n")
        except queue.Full:
            emit("slow_consumer", side="host")
            raise

    def reject(ident, reason):
        reply(dict(jsonrpc="2.0", id=ident, error=dict(code=-32000, message=reason)))

    def spawn():
        from .launch import approved
        if not approved(launch_guard, server, command, processor):
            emit("launch_approval_failed")
            return None
        proc = subprocess.Popen(
            command,
            env=child_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        emit("spawn", pid=proc.pid)
        return proc

    check = preflight(command, child_env)
    emit("preflight", **check)
    if not check["executable"] or not check["cwd"]:
        return 2
    processor = SentinelGatewayProcessor(
        server_id=server,
        agent_id=agent,
        policy=policy,
        metadata_only=metadata_only,
        protocol_version=protocol_version,
        redactor=redactor,
    )
    scheduler = Scheduler(settings)
    frame = settings.get("frame_bytes", 1048576)
    pause = False
    draining = None
    partial = {}
    pending = {}
    warnings = deque(maxlen=settings.get("warnings", 32))
    events = queue.Queue(maxsize=64)
    writes = queue.Queue(maxsize=32)
    last = ms()
    startup = settings.get("ready_ms", 30000)
    drain_ms = settings.get("drain_ms", 5000)
    idle = settings.get("idle_ms", 0)
    runtime = settings.get("runtime_ms", 0)
    tiers = settings.get("risk_timeouts_ms", {})
    grace = settings.get("cancel_grace_ms", 1000)
    risks = {
        "read_only",
        "reversible_write",
        "irreversible_external",
        "irreversible_financial",
    }
    if (
        not isinstance(tiers, dict)
        or not set(tiers) <= risks
        or any(type(v) is not int or v < 1 for v in tiers.values())
    ):
        raise ValueError("invalid risk timeouts")
    deadlines = {}
    cancelling = {}
    retries = settings.get("restarts", 0)
    write_ms = settings.get("write_ms", 5000)
    restart_window = settings.get("restart_window_ms", 50)
    if (
        any(
            type(v) is not int or v < 0
            for v in [
                startup,
                drain_ms,
                idle,
                retries,
                frame,
                write_ms,
                restart_window,
                runtime,
                grace,
            ]
        )
        or frame < 1
    ):
        raise ValueError("invalid supervisor settings")
    proc = spawn()
    if proc is None:
        return 2
    # Retry only failures before intake opens. No previously sent call can be repeated.
    for _ in range(retries):
        try:
            proc.wait(timeout=restart_window / 1000)
        except subprocess.TimeoutExpired:
            break
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            pipe.close()
        if proc.returncode == 0:
            emit("exit", code=0)
            return 0
        emit("restart", code=proc.returncode)
        proc = spawn()
        if proc is None:
            return 2

    def writer():
        try:
            while True:
                message = writes.get()
                if message is None:
                    break
                raw = memoryview(json.dumps(message).encode() + b"\n")
                while raw:
                    size = proc.stdin.write(raw)
                    if not size:
                        raise BrokenPipeError
                    raw = raw[size:]
                events.put(("sent", None))
        except (OSError, ValueError):
            events.put(("broken", None))
        finally:
            proc.stdin.close()

    threads = [
        threading.Thread(target=watch, args=(pipe, side, events, frame), daemon=True)
        for side, pipe in (
            ("client", sys.stdin.buffer),
            ("child", proc.stdout),
            ("warning", proc.stderr),
        )
    ]
    threads.append(threading.Thread(target=writer, daemon=True))
    host_thread = threading.Thread(target=host_writer, daemon=True)
    host_thread.start()
    for thread in threads:
        thread.start()
    ready = False
    closing = False
    sent = 0
    bookmark = None
    last_count = None
    error = 0
    outstanding_since = None

    def forward(message):
        nonlocal sent, outstanding_since
        if not sent:
            outstanding_since = ms()
        writes.put_nowait(message)
        sent += 1
        if "method" in message and "id" in message:
            pending[message["id"]] = message["method"]

    try:
        emit("intake")
        while True:
            now = ms()
            if control and control.is_file():
                try:
                    mode = json.loads(control.read_text(encoding="utf8"))
                except (ValueError, OSError):
                    mode = {"mode": "pause"}
                new = mode.get("mode", "run") != "run"
                if pause != new:
                    pause = new
                    emit("paused" if pause else "resumed")
                if mode.get("mode") == "drain" and draining is None:
                    draining = now + drain_ms
                if mode.get("bookmark") != bookmark:
                    bookmark = mode.get("bookmark")
                    emit("bookmark", label=str(bookmark)[:120])
            if not ready and startup and now >= startup and draining is None:
                emit("readiness_timeout")
                error = 2
                break
            if (
                idle
                and now - last >= idle
                and not pending
                and not scheduler.pending
                and draining is None
            ):
                draining = now + drain_ms
                emit("idle")
            if any(
                now - t >= settings.get("partial_ms", 5000) for t in partial.values()
            ):
                emit("partial_timeout")
                error = 2
                break
            writing_since = host_start
            if host_failed.is_set() or (
                writing_since is not None and now - writing_since > write_ms
            ):
                emit("slow_consumer", side="host")
                error = 2
                break
            if sent and now - outstanding_since > write_ms:
                emit("slow_consumer", side="upstream")
                error = 2
                break
            if any(now >= end for end in cancelling.values()):
                emit("cancellation_timeout", count=len(cancelling))
                error = 2
                break
            for ident, (end, tier) in list(deadlines.items()):
                if now < end:
                    continue
                del deadlines[ident]
                cancelling[ident] = now + grace
                emit("execution_timeout", risk=tier)
                reject(ident, "Execution deadline exceeded. Outcome unknown.")
                if not closing:
                    forward(
                        dict(
                            jsonrpc="2.0",
                            method="notifications/cancelled",
                            params=dict(
                                requestId=ident, reason="Execution deadline exceeded"
                            ),
                        )
                    )
            if draining is not None:
                remaining = max(0, draining - now)
                if remaining // 1000 != last_count:
                    emit("drain", remaining_ms=remaining)
                    last_count = remaining // 1000
                if remaining == 0:
                    emit("drain_timeout")
                    error = 2
                    break
                if (
                    not closing
                    and not scheduler.pending
                    and not sent
                    and not deadlines
                    and not cancelling
                ):
                    writes.put_nowait(None)
                    closing = True
            if not closing and (not pause or draining is not None):
                while not writes.full():
                    job = scheduler.take(ms(), time.localtime().tm_hour)
                    while scheduler.rejections:
                        item = scheduler.rejections.pop()
                        reject(item["id"], item["reason"])
                    if not job:
                        break
                    evaluations = []
                    allowed, denial = processor.process_client_message(
                        job.body, on_evaluated=evaluations.append
                    )
                    if denial or ms() >= job.deadline:
                        scheduler.running.pop(job.id)
                        if denial:
                            reply(denial)
                        else:
                            reject(job.id, "deadline")
                    elif allowed and len(evaluations) == 1:
                        # Honor the exact policy snapshot that allowed this job.
                        risk = evaluations[0].risk_class
                        forward(allowed)
                        budget = tiers.get(risk, runtime)
                        if budget:
                            deadlines[job.id] = (ms() + budget, risk)
                    else:
                        raise ValueError("no policy result")
            try:
                kind, raw = events.get(timeout=0.025)
            except queue.Empty:
                continue
            if kind == "sent":
                sent -= 1
                outstanding_since = ms()
                continue
            if kind in ("overflow", "broken"):
                emit(kind)
                error = 2
                break
            if kind.endswith("-start"):
                if kind != "warning-start":
                    partial[kind[:-6]] = now
                continue
            if kind.endswith("-end"):
                partial.pop(kind[:-4], None)
                continue
            if kind == "warning":
                label = hashlib.sha256(raw).hexdigest()[:16]
                if warnings and warnings[-1]["fingerprint"] == label:
                    warnings[-1]["count"] += 1
                else:
                    warnings.append(dict(fingerprint=label, count=1))
                continue
            if kind == "warning-closed":
                continue
            if kind == "child-closed":
                if raw or pending or scheduler.pending:
                    error = 2
                break
            if kind == "client-closed":
                if raw:
                    emit("truncated_input")
                    error = 2
                if draining is None:
                    draining = ms() + drain_ms
                continue
            last = ms()
            message = decode_frame(raw, frame)
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                raise ValueError("invalid frame")
            ident = message.get("id")
            if "id" in message and type(ident) not in (str, int):
                raise ValueError("invalid request id")
            if kind == "child":
                if "method" not in message and ident in cancelling:
                    # A late result must never follow a timeout response to the host.
                    del cancelling[ident]
                    pending.pop(ident, None)
                    scheduler.running.pop(ident, None)
                    emit("late_response_discarded")
                    continue
                outgoing, rejection = processor.route_server_message(message)
                if "method" not in message:
                    deadlines.pop(ident, None)
                    method = pending.pop(ident, None)
                    scheduler.running.pop(ident, None)
                    if (
                        not processor.handshake
                        and method == "initialize"
                        and outgoing
                        and isinstance(outgoing.get("result"), dict)
                    ):
                        ready = True
                        emit(
                            "ready",
                            capabilities=sorted(
                                message["result"].get("capabilities", {})
                            ),
                        )
                if rejection is not None:
                    if not closing:
                        forward(rejection)
                elif outgoing is not None:
                    reply(outgoing)
                continue
            method = message.get("method")
            if draining is not None and method:
                if ident is not None:
                    reject(ident, "draining")
                continue
            if (
                method
                and ident is not None
                and (ident in pending or ident in scheduler.pending)
            ):
                raise ValueError("duplicate id")
            if method == "tools/call":
                params = message.get("params", {})
                if ident is None or not isinstance(params, dict):
                    raise ValueError("invalid call")
                if not ready:
                    reject(ident, "not initialized")
                    continue
                if pause:
                    reject(ident, "intake paused")
                    emit("paused_call")
                    continue
                tool = params["name"]
                job = Job(
                    ident,
                    agent,
                    tool,
                    last,
                    0,
                    len(raw),
                    last + settings.get("deadline_ms", 30000),
                    tool in settings.get("interactive", []),
                    message,
                )
                if not scheduler.submit(job):
                    reject(ident, scheduler.rejections.pop()["reason"])
                else:
                    emit(
                        "queued", bytes=scheduler.bytes, waiting=len(scheduler.pending)
                    )
            elif method == "notifications/cancelled" and scheduler.remove(
                message["params"]["requestId"]
            ):
                emit("cancelled_queued")
            elif not closing:
                allowed, denial = processor.process_client_message(message)
                if denial is not None:
                    reply(denial)
                elif allowed is not None:
                    forward(allowed)
                    if processor.handshake and method == "notifications/initialized":
                        ready = True
                        emit("ready", protocol=protocol_version)
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        queue.Full,
        RecursionError,
    ):
        emit("invalid_or_overloaded")
        error = 2
    finally:
        if proc.poll() is None and (error or not closing):
            proc.terminate()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            pipe.close()
        try:
            replies.put(None, timeout=write_ms / 1000 if not error else 0)
        except queue.Full:
            error = 2
        host_thread.join(timeout=write_ms / 1000 if not error else 0.1)
        if host_failed.is_set() or host_thread.is_alive():
            emit("slow_consumer", side="host")
            error = 2
        emit(
            "exit",
            child_pipes_closed=all(
                p.closed for p in (proc.stdin, proc.stdout, proc.stderr)
            ),
            host_writer_stopped=not host_thread.is_alive(),
            code=proc.returncode,
            meaning=explain(proc.returncode),
            unfinished=list(pending),
            waiting=list(scheduler.pending),
            diagnostics=list(warnings),
            consumption=dict(scheduler.used),
        )
    return error or proc.returncode or 0
