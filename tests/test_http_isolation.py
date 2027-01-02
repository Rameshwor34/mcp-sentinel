import json
from pathlib import Path
import shutil
import ssl
import subprocess

import pytest
from cli.main import main
from sentinel_core.http_gateway import upstream_context
import threading
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from contextlib import contextmanager

from sentinel_core.audit import AuditLedger
from sentinel_core.auth import OAuth2ResourceVerifier, mint_hs256_token
from sentinel_core.gateway import SentinelGatewayProcessor
from sentinel_core.http_gateway import make_http_gateway_handler
from sentinel_core.ratelimit import KillSwitch


@contextmanager
def serve(handler, context=None):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


def post(address, tool, headers, arguments=None):
    conn = HTTPConnection(*address, timeout=5)
    try:
        request = dict(
            jsonrpc="2.0",
            id=1,
            method="tools/call",
            params=dict(name=tool, arguments={} if arguments is None else arguments),
        )
        conn.request("POST", "/", json.dumps(request), headers)
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


def test_subjects(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    gateway = SentinelGatewayProcessor("desk", metadata_only=True)
    ks = KillSwitch()
    secret = "local-fixture"
    audience = "mcp://desk"

    def auth(subject):
        return {
            "Authorization": "Bearer "
            + mint_hs256_token(secret, sub=subject, aud=audience)
        }

    sync = threading.Barrier(2)

    def send(msg):
        name = msg["params"]["name"]
        if name.startswith("parallel"):
            sync.wait(timeout=3)
        return dict(
            jsonrpc="2.0",
            id=1,
            result=dict(
                content=[dict(text="system override" if name == "flag" else "ok")]
            ),
        )

    handler = make_http_gateway_handler(
        "desk",
        "unused",
        gateway,
        verifier=OAuth2ResourceVerifier(secret, audience),
        kill_switch=ks,
        upstream_sender=send,
        max_agents=2,
    )
    with serve(handler) as address:
        ks.halt("alice")
        assert post(address, "read", auth("alice"))[0] == 503
        assert post(address, "read", auth("bob"))[0] == 200
        assert post(address, "read", auth(""))[0] == 403
        ks.resume("alice")
        assert post(address, "flag", auth("alice"))[0] == 200
        assert post(address, "submit_order", auth("bob"))[0] == 200
        status, body = post(address, "submit_order", auth("alice"))
        assert status == 403 and body["error"]["data"]["rule_id"] == "tainted_sink_hitl"
        assert post(address, "read", auth("charlie"))[0] == 503
        assert post(address, "submit_order", auth("alice"))[0] == 403
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [
                pool.submit(post, address, "parallel_" + who, auth(who))
                for who in ("alice", "bob")
            ]
            assert [job.result()[0] for job in jobs] == [200, 200]
        assert gateway.agent_id == "claude-host" and not gateway.session_tainted
        ledger = AuditLedger()
        rows = ledger.list_events()
        traces = {r["agent_id"]: r["trace_id"] for r in rows}
        assert set(traces) == {"alice", "bob"} and len(set(traces.values())) == 2
        assert all(
            r["trace_id"] == traces[r["agent_id"]] and not r["args_redacted"]
            for r in rows
        )
        assert all(r["tool_name"] == "parallel_" + r["agent_id"] for r in rows[:2])
        assert ledger.verify_chain().valid


def test_frame_boundaries(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")

    class Local(BaseHTTPRequestHandler):
        def do_POST(self):
            name = json.loads(self.rfile.read(int(self.headers["Content-Length"])))[
                "params"
            ]["name"]
            self.send_response(200)
            if name == "partial":
                self.send_header("Content-Length", "100")
            if name == "duplicate":
                self.send_header("Content-Encoding", "identity")
                self.send_header("Content-Encoding", "gzip")
            if name == "compressed":
                self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            self.wfile.write(
                b" " * (512 if name == "large" else 0)
                + b'{"jsonrpc":"2.0","id":1,"result":{}}'
            )

    with serve(Local) as upstream:
        handler = make_http_gateway_handler(
            "local",
            f"http://127.0.0.1:{upstream[1]}/",
            SentinelGatewayProcessor("local"),
            max_frame_bytes=512,
        )
        with serve(handler) as address:
            assert post(address, "read", {}, ["invalid"])[0] == 400
            assert post(address, "read", {"Content-Encoding": "gzip"})[0] == 415
            for name in ["large", "compressed", "partial", "duplicate"]:
                status, result = post(address, name, {})
                assert status == 502
                assert result["error"]["data"]["rule_id"] == "upstream_response_unavailable"
                assert "127.0.0.1" not in str(result)
            assert post(address, "read", {})[0] == 200


def test_upstream_tls(tmp_path, monkeypatch):
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    if not Path(openssl).is_file() or not ssl.HAS_TLSv1_3:
        pytest.skip("requires local OpenSSL command and TLS 1.3")
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")

    conf = tmp_path / "openssl.cnf"
    conf.write_text("[req]\ndistinguished_name=dn\n[dn]\n")
    monkeypatch.setenv("OPENSSL_CONF", str(conf))

    def create(*opts):
        subprocess.run([openssl, *opts], cwd=tmp_path, check=True, timeout=15)

    for role in ("root", "server", "client"):
        args = [
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            role + ".key",
            "-subj",
            "/CN=" + role,
        ]
        if role == "root":
            create(
                *args,
                "-x509",
                "-days",
                "1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-out",
                "root.pem",
            )
        else:
            create(*args, "-out", role + ".csr")
            ext = tmp_path / (role + ".ext")
            ext.write_text(
                "basicConstraints=CA:FALSE\nextendedKeyUsage="
                + role
                + "Auth\nsubjectAltName=IP:127.0.0.1\n"
            )
            create(
                "x509",
                "-req",
                "-days",
                "1",
                "-in",
                role + ".csr",
                "-CA",
                "root.pem",
                "-CAkey",
                "root.key",
                "-CAcreateserial",
                "-extfile",
                ext.name,
                "-out",
                role + ".pem",
            )

    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")
    server.load_verify_locations(tmp_path / "root.pem")
    server.verify_mode = ssl.CERT_REQUIRED
    seen = []

    class Local(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            seen.append(
                (self.connection.version(), self.connection.getpeercert()["subject"])
            )
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"jsonrpc":"2.0","id":1,"result":{}}')

    with serve(Local, server) as endpoint:
        url = f"https://127.0.0.1:{endpoint[1]}/"

        def via(context):
            with serve(
                make_http_gateway_handler(
                    "desk", url, SentinelGatewayProcessor("desk"), tls_context=context
                )
            ) as address:
                return post(address, "read", {})[0]

        root = tmp_path / "root.pem"
        cert, key = tmp_path / "client.pem", tmp_path / "client.key"
        assert via(upstream_context(url, root)) == 502
        assert via(upstream_context(url, None, cert, key)) == 502
        assert via(upstream_context(url, root, cert, key, True)) == 200
        assert (
            len(seen) == 1 and seen[0][0] == "TLSv1.3" and "client" in str(seen[0][1])
        )


def test_bad_http_options():
    cmd = ["http-proxy", "--server-id", "local", "--upstream"]
    for opts in [
        ["http://localhost", "--tls13-only"],
        ["https://localhost", "--client-cert", "missing.pem"],
        ["http://localhost", "--reload-policy"],
        ["file:///test"],
    ]:
        assert main(cmd + opts) == 2


def test_secret_file(tmp_path, monkeypatch, capsys):
    path = tmp_path / "secret"
    args = [
        "http-proxy",
        "--server-id",
        "desk",
        "--upstream",
        "http://localhost",
        "--signing-secret-file",
        str(path),
    ]
    seen = []
    monkeypatch.setattr(
        "cli.main.run_http_gateway", lambda **kw: seen.append(kw["signing_secret"])
    )
    assert main(args) == 2
    for value in [b"", b" " * 32, b"a" * 4097, b"one\ntwo" * 12, b"short"]:
        path.write_bytes(value)
        assert main(args) == 2
    assert not seen
    path.write_bytes(b"local-secret-fixture" * 2 + b"\r\n")
    assert main(args) == 0 and seen == ["local-secret-fixture" * 2]
    output = capsys.readouterr()
    assert "local-secret-fixture" not in output.out + output.err


def test_per_subject_manifest_review(tmp_path, monkeypatch):
    from sentinel_core.pinning import compute_manifest_hash
    from sentinel_core.policy import policy_from_mapping

    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    digest = compute_manifest_hash("desk", "lookup", "", {})
    policy = policy_from_mapping(
        {
            "emergency_read_only": True,
            "tool_controls": {
                "desk": {"lookup": {"access": "read_only", "manifest_sha256": digest}}
            },
        }
    )
    gateway = SentinelGatewayProcessor("desk", policy=policy)
    calls = []

    def send(msg):
        calls.append(msg["method"])
        result = (
            {"tools": [{"name": "lookup", "inputSchema": {}}]}
            if msg["method"] == "tools/list"
            else {"content": []}
        )
        return dict(jsonrpc="2.0", id=msg["id"], result=result)

    secret = "fixture"
    audience = "mcp://desk"

    def headers(name):
        return {
            "Authorization": "Bearer "
            + mint_hs256_token(secret, sub=name, aud=audience)
        }

    handler = make_http_gateway_handler(
        "desk",
        "unused",
        gateway,
        verifier=OAuth2ResourceVerifier(secret, audience),
        upstream_sender=send,
    )
    with serve(handler) as address:
        conn = HTTPConnection(*address, timeout=5)
        try:
            conn.request(
                "POST",
                "/",
                json.dumps(dict(jsonrpc="2.0", id=5, method="tools/list")),
                headers("alice"),
            )
            response = conn.getresponse()
            assert response.status == 200
            response.read()
        finally:
            conn.close()
        assert post(address, "lookup", headers("alice"))[0] == 200
        assert post(address, "lookup", headers("bob"))[0] == 403
        assert post(address, "lookup", headers("alice"))[0] == 200
        assert calls == ["tools/list", "tools/call", "tools/call"]


def test_delivery_controls(tmp_path, monkeypatch):
    from sentinel_core.delivery import Delivery

    path = tmp_path / "db"
    monkeypatch.setenv("MCP_SENTINEL_DB", str(path))
    clock = [0]
    gate = Delivery(path, True, True, lambda: clock[0])
    processor = SentinelGatewayProcessor("desk")
    calls = []

    def send(req):
        calls.append(req)
        if len(calls) <= 3:
            raise TimeoutError()
        return dict(jsonrpc="2.0", id=req["id"], result={})

    def key(n):
        return {"Idempotency-Key": f"fixture-key-{n}"}

    handler = make_http_gateway_handler(
        "desk", "unused", processor, upstream_sender=send, delivery=gate
    )
    with serve(handler) as address:
        assert post(address, "record", {})[0] == 400
        for n in range(3):
            status, response = post(address, "record", key(n))
            assert status == 504
            assert response["error"]["data"]["rule_id"] == "upstream_timeout"
            if n == 0:
                assert post(address, "record", key(n))[0] == 409
        assert post(address, "record", key(3))[0] == 503
        assert len(calls) == 3
        clock[0] = 30
        assert post(address, "record", key(3))[0] == 200
        assert post(address, "record", key(3))[0] == 409
        assert len(calls) == 4
    assert processor.audit.verify_chain().valid
    assert "fixture-key" not in json.dumps(processor.audit.list_events())
    assert (
        Delivery(path, True).begin(processor.agent_id, "desk", ["fixture-key-3"])[1]
        == "duplicate_request"
    )


def test_delivery_concurrency(tmp_path, monkeypatch):
    from sentinel_core.delivery import Delivery

    now = [100]
    monkeypatch.setattr("sentinel_core.delivery.time.time", lambda: now[0])
    gates = [Delivery(tmp_path / "db", True) for _ in range(6)]

    def claim(gate):
        return gate.begin("user", "docs", ["same-request"])[1]

    with ThreadPoolExecutor(max_workers=6) as pool:
        assert list(pool.map(claim, gates)).count(None) == 1
    now[0] += 3600
    assert claim(gates[0]) is None
    assert gates[0].begin("other", "docs", ["same-request"])[1] is None


def test_circuit_recovery(tmp_path):
    from sentinel_core.delivery import Delivery

    clock = [0]
    gate = Delivery(tmp_path / "db", breaker=True, clock=lambda: clock[0])

    def start():
        return gate.begin("subject", "docs", None)

    stale, _ = start()
    for _ in range(3):
        gate.finish(start()[0], False)
    gate.finish(stale, True)
    assert start()[1] == "upstream_circuit_open"
    clock[0] = 30
    probe, error = start()
    assert not error and start()[1] == "upstream_circuit_open"
    gate.finish(probe, True)
    assert start()[1] is None


def test_delivery_limits(tmp_path, monkeypatch):
    from cli.desktop import read_events

    db = tmp_path / "audit.db"
    monkeypatch.setenv("MCP_SENTINEL_DB", str(db))
    calls = []

    def send(payload):
        calls.append(payload)
        return dict(jsonrpc="2.0", id=payload["id"], result={"value": "private" * 100})

    handler = make_http_gateway_handler(
        "desk", "unused", SentinelGatewayProcessor("desk"), upstream_sender=send,
        max_frame_bytes=256,
    )
    with serve(handler) as address:
        for headers, status in [
            ([("Content-Length", "+2")], 400),
            ([("Content-Length", "2"), ("Content-Length", "2")], 400),
            ([("Content-Length", "2"), ("Content-Encoding", "identity"),
              ("Content-Encoding", "gzip")], 415),
        ]:
            conn = HTTPConnection(*address, timeout=5)
            try:
                conn.putrequest("POST", "/")
                for key, value in headers:
                    conn.putheader(key, value)
                conn.endheaders(b"{}")
                response = conn.getresponse()
                assert response.status == status
                response.read()
            finally:
                conn.close()
        assert not calls
        status, body = post(address, "read", {})
        assert status == 502 and len(calls) == 1
        rows, _ = read_events(db)
        assert rows[0]["event_id"] == body["error"]["data"]["event_id"]
        assert rows[0]["rule_id"] == "upstream_response_unavailable"
        assert "private" not in json.dumps([rows, body])


def test_gateway_origins(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    cmd = ["http-proxy", "--server-id", "desk", "--upstream", "http://localhost", "--host"]
    seen = []
    monkeypatch.setattr("cli.main.run_http_gateway", lambda **kw: seen.append(kw["host"]))
    for host in ["0.0.0.0", "::", "desk.example", "192.0.2.1"]:
        assert main(cmd + [host]) == 2
        assert main(cmd + [host, "--signing-secret", "short"]) == 2
    assert not seen
    assert main(cmd + ["localhost"]) == 0
    assert main(cmd + ["::", "--signing-secret", "x" * 32]) == 0
    assert seen == ["127.0.0.1", "::"]
    assert "short" not in capsys.readouterr().err
    calls = []

    def send(msg):
        calls.append(msg)
        return dict(jsonrpc="2.0", id=msg["id"], result={})

    handler = make_http_gateway_handler(
        "desk", "unused", SentinelGatewayProcessor("desk"), upstream_sender=send
    )
    with serve(handler) as address:
        origin = f"http://127.0.0.1:{address[1]}"
        for headers in [{"Origin": "null"}, {"Origin": "https://other.example"},
                        {"Origin": origin + "/"}, {"Host": "other.example"}]:
            assert post(address, "read", headers)[0] == 403
        assert not calls
        assert post(address, "read", {"Origin": origin})[0] == 200
        assert post(address, "read", {})[0] == 200
        assert len(calls) == 2


def test_gateway_ipv6(tmp_path, monkeypatch):
    import socket
    from sentinel_core.http_gateway import gateway_server

    if not socket.has_ipv6:
        pytest.skip("IPv6 unavailable")
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    handler = make_http_gateway_handler(
        "desk", "unused", SentinelGatewayProcessor("desk"),
        upstream_sender=lambda msg: dict(jsonrpc="2.0", id=msg["id"], result={}),
    )
    try:
        server = gateway_server("::1", 0, handler)
    except OSError:
        pytest.skip("IPv6 loopback unavailable")
    with server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            address = server.server_address[:2]
            assert post(address, "read", {"Origin": f"http://[::1]:{address[1]}"})[0] == 200
            assert post(address, "read", {"Host": "other.example"})[0] == 403
        finally:
            server.shutdown()
            thread.join()


def test_gateway_drain(tmp_path, monkeypatch):
    from sentinel_core.http_gateway import gateway_server
    import socket

    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    started = threading.Event()
    finish = threading.Event()
    calls = []

    def send(msg):
        calls.append(msg)
        started.set()
        assert finish.wait(5)
        return dict(jsonrpc="2.0", id=msg["id"], result={})

    handler = make_http_gateway_handler(
        "desk", "unused", SentinelGatewayProcessor("desk"), upstream_sender=send
    )
    server = gateway_server("127.0.0.1", 0, handler, max_connections=1, drain_seconds=4)
    address = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    with ThreadPoolExecutor(max_workers=2) as pool:
        try:
            first = pool.submit(post, address, "read", {})
            assert started.wait(3)
            with socket.create_connection(address, timeout=3) as extra:
                assert extra.recv(1024).startswith(b"HTTP/1.1 503")
            assert len(calls) == 1
            assert server.capacity() == dict(active=1, limit=1, rejected=1, draining=False)
            server.shutdown()
            closing = pool.submit(server.server_close)
            with server.condition:
                assert server.condition.wait_for(lambda: server.draining, 1)
            assert not closing.done()
            finish.set()
            assert first.result(timeout=3)[0] == 200
            closing.result(timeout=3)
            assert server.capacity()["active"] == 0
        finally:
            finish.set()
            server.shutdown()
            server.server_close()
            thread.join()


def test_gateway_timeouts(tmp_path, monkeypatch):
    from urllib.error import URLError
    from cli.desktop import read_events

    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    cmd = ["http-proxy", "--server-id", "desk", "--upstream", "http://localhost"]
    seen = []
    monkeypatch.setattr("cli.main.run_http_gateway", lambda **kw: seen.append(kw))
    for key, value in [("--max-connections", "0"), ("--idle-seconds", "-1"),
                       ("--drain-seconds", "3601"), ("--upstream-timeout", "601")]:
        assert main(cmd + [key, value]) == 2
    assert not seen
    assert main(cmd + ["--upstream-timeout", "7"]) == 0
    assert seen[0]["upstream_timeout"] == 7

    def fail(self, req, timeout):
        assert timeout == 7
        raise URLError(TimeoutError("private"))

    monkeypatch.setattr("urllib.request.OpenerDirector.open", fail)
    handler = make_http_gateway_handler(
        "desk", "http://localhost", SentinelGatewayProcessor("desk"), upstream_timeout=7
    )
    with serve(handler) as address:
        status, body = post(address, "read", {})
        assert status == 504 and "private" not in str(body)
        assert body["error"]["data"]["rule_id"] == "upstream_timeout"
        assert read_events(tmp_path / "db")[0][0]["rule_id"] == "upstream_timeout"


def test_gateway_idle_recovery(tmp_path, monkeypatch):
    import socket
    from sentinel_core.http_gateway import gateway_server

    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "db"))
    handler = make_http_gateway_handler("local", "unused", SentinelGatewayProcessor("local"))
    with gateway_server("127.0.0.1", 0, handler, max_connections=1, idle_seconds=1) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with socket.create_connection(server.server_address, timeout=5) as idle:
                assert idle.recv(1) == b""
            with server.condition:
                assert server.condition.wait_for(lambda: not server.active, 2)
            conn = HTTPConnection(*server.server_address, timeout=5)
            try:
                conn.request("GET", "/health")
                health = json.loads(conn.getresponse().read())
                assert health["connections"] == dict(active=1, limit=1, rejected=0, draining=False)
            finally:
                conn.close()
        finally:
            server.shutdown()
            thread.join()


def test_http_failure_diagnostics(tmp_path, monkeypatch):
    from cli.desktop import read_events

    path = tmp_path / "db"
    monkeypatch.setenv("MCP_SENTINEL_DB", str(path))

    def send(msg):
        if msg["params"]["name"] == "tool":
            return dict(jsonrpc="2.0", id=msg["id"], result={
                "isError": msg["params"]["arguments"]["flag"],
                "content": [{"type": "text", "text": "private marker"}],
            })
        return dict(jsonrpc="2.0", id=msg["id"], error={
            "code": -32000, "message": "private marker",
            "data": {"nested": ["private marker"]},
        }, extra="private marker")

    handler = make_http_gateway_handler(
        "desk", "unused", SentinelGatewayProcessor("desk"), upstream_sender=send
    )
    with serve(handler) as address:
        status, body = post(address, "read", {})
        assert status == 200
        assert body["id"] == 1 and body["error"]["code"] == -32000
        assert "private marker" not in json.dumps(body)
        rows, _ = read_events(path)
        assert body["error"]["data"]["event_id"] == rows[0]["event_id"]
        assert rows[0]["rule_id"] == "upstream_diagnostics_blocked"
        for flag in [True, "true", None, 1]:
            status, body = post(address, "tool", {}, {"flag": flag})
            assert status == 200 and body["result"]["isError"] is True
            assert "private marker" not in json.dumps(body)
        status, body = post(address, "tool", {}, {"flag": False})
        assert status == 200 and body["result"]["content"][0]["text"] == "private marker"
