"""Offline MCP exchange diagnostics. Input is ordered JSONL, one session per file."""
import json
from collections import Counter
from html import escape
from pathlib import Path

ERRORS = {-32700: "parse error", -32600: "invalid request", -32601: "method not found",
          -32602: "invalid params", -32603: "internal error"}


def analyze(lines):
    pending, tokens, cancelled, cursors = {}, {}, {}, set()
    pairs, issues, sequence, progress = [], [], [], []
    notifications, methods, sizes, errors, malformed = (Counter() for _ in range(5))
    phase = "new"
    handshake = {}
    last = 0
    late = 0

    def flag(reason):
        issues.append({"line": number, "reason": reason})

    for number, line in enumerate(lines, 1):
        length = len(line.encode("utf8"))
        sizes[next(k for k in (256, 1024, 4096, 65536, float("inf")) if length <= k)] += 1
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            malformed["json"] += 1
            flag("invalid JSON")
            continue
        if not isinstance(event, dict) or event.get("from") not in ("client", "server"):
            malformed["envelope"] += 1
            flag("invalid sender")
            continue
        side = event["from"]
        peer = "server" if side == "client" else "client"
        msg = event.get("message")
        ms = event.get("ms")
        if type(ms) is not int or ms < last or not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            malformed["frame"] += 1
            flag("invalid timestamp or message")
            continue
        last = ms
        ident = msg.get("id")
        if "id" in msg and type(ident) not in (str, int):
            flag("invalid MCP id")
            continue
        if "method" in msg:
            method = msg["method"]
            params = msg.get("params", {})
            if not isinstance(method, str) or not isinstance(params, dict) or {"result","error"} & msg.keys():
                flag("invalid method frame")
                continue
            methods[side + "/" + method] += 1
            sequence.append((side, method))
            if method == "initialize" and side == "client" and phase == "new" and ident is not None:
                phase = "initializing"
                handshake["requested"] = params.get("protocolVersion")
            elif method == "notifications/initialized" and phase == "ready" and side == "client" and ident is None:
                phase = "active"
            elif method in ("initialize", "notifications/initialized"):
                flag("out of order initialization")
            elif phase != "active" and method not in ("ping", "notifications/message"):
                flag("activity before initialization")
            if ident is None:
                notifications[method] += 1
                if method == "notifications/cancelled":
                    target = params.get("requestId")
                    if type(target) in (str, int) and (side, target) in pending:
                        cancelled.setdefault((side, target), ms)
                    else:
                        flag("unknown cancellation")
                if method == "notifications/progress":
                    token, value = params.get("progressToken"), params.get("progress")
                    if type(token) not in (int, str) or (peer, token) not in tokens or type(value) not in (int,float):
                        flag("invalid progress")
                        continue
                    ref = tokens[peer, token]
                    request = pending[ref]
                    if "progress" in request and value <= request["progress"]:
                        flag("non-increasing progress")
                    request["progress"] = value
                    progress.append({"line": number, "request": request["line"], "value": value})
                continue
            key = (side, ident)
            if key in pending:
                flag("duplicate outstanding id")
                continue
            meta = params.get("_meta")
            token = meta.get("progressToken") if isinstance(meta, dict) else None
            if type(token) not in (str, int):
                token = None
            elif (side, token) in tokens:
                flag("duplicate progress token")
                token = None
            else:
                tokens[side, token] = key
            if method.endswith("/list"):
                cursor = params.get("cursor")
                if cursor is None:
                    cursors = {c for c in cursors if c[:2] != (side, method)}
                elif isinstance(cursor, str):
                    if (side, method, cursor) in cursors:
                        flag("repeated pagination cursor")
                    cursors.add((side, method, cursor))
            pending[key] = dict(line=number, ms=ms, method=method, token=token)
            continue
        if ("result" in msg) == ("error" in msg) or ident is None:
            flag("expected id and exactly one result or error")
            continue
        if "error" in msg:
            err = msg["error"]
            if not isinstance(err, dict) or type(err.get("code")) is not int or not isinstance(err.get("message"), str):
                flag("invalid error")
                continue
            code = err["code"]
            errors[f"{code} {ERRORS.get(code, 'application or server error')}"] += 1
        key = (peer, ident)
        request = pending.pop(key, None)
        if request is None:
            flag("unmatched reply")
            continue
        tokens.pop((peer, request["token"]), None)
        pair = dict(request=request["line"], reply=number, elapsed_ms=ms-request["ms"])
        if key in cancelled:
            late += 1
            pair["after_cancel_ms"] = ms - cancelled.pop(key)
        pairs.append(pair)
        sequence.append((side, "reply to " + request["method"]))
        if request["method"] == "initialize" and peer == "client" and phase == "initializing":
            result = msg.get("result")
            if isinstance(result, dict) and isinstance(result.get("protocolVersion"), str):
                phase = "ready"
                handshake["selected"] = result["protocolVersion"]
                if handshake.get("requested") != handshake["selected"]:
                    handshake["version_note"] = "Server proposed a different version. Check client support."
                caps = result.get("capabilities", {})
                if isinstance(caps, dict):
                    handshake["capabilities"] = sorted(caps)
            else:
                flag("initialization failed")
    return dict(phase=phase, handshake=handshake, issues=issues, pairs=pairs, progress=progress,
                pending_lines=[v["line"] for v in pending.values()], late_replies=late,
                methods=methods, notifications=notifications, malformed=malformed, errors=errors,
                frame_bytes_upper_bound={str(k):v for k,v in sizes.items()}, sequence=sequence)


def diagram(report, path: Path):
    rows = report["sequence"]
    with path.open("x", encoding="utf8") as out:
        out.write(f'<svg xmlns="http://www.w3.org/2000/svg" width="720" height="{60+42*len(rows)}">'
                  '<rect width="100%" height="100%" fill="white"/>'
                  '<text x="20" y="20">Client</text><text x="640" y="20">Server</text>')
        for i, (side, method) in enumerate(rows):
            y = 58 + i*42
            tip, base = (665,655) if side == "client" else (45,55)
            label = escape("".join(c if c.isprintable() else "?" for c in method[:70]))
            out.write(f'<text x="355" y="{y-6}" text-anchor="middle">{label}</text>'
                      f'<path d="M45 {y} H665 M{base} {y-5} L{tip} {y} L{base} {y+5}" '
                      'fill="none" stroke="#126478"/>')
        out.write('</svg>')
