from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread
from base64 import b64encode

from cli.main import main
from sdks.python.mcp_sentinel_sdk import SentinelClient
from sentinel_core.server import SentinelAPIHandler


def test_operator_auth(tmp_path, monkeypatch):
    path = tmp_path / "key"
    token = "a" * 43
    monkeypatch.setenv(
        "MCP_SENTINEL_REDIS_URL", "redis://user:" + token + "@example.invalid"
    )
    path.write_text(token + "\n")
    with ThreadingHTTPServer(("127.0.0.1", 0), SentinelAPIHandler) as server:
        server.token_file = path
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:

            def status(url, *headers):
                conn = HTTPConnection(*server.server_address, timeout=3)
                try:
                    conn.putrequest("GET", url)
                    for value in headers:
                        conn.putheader("Authorization", value)
                    conn.endheaders()
                    response = conn.getresponse()
                    assert token.encode() not in response.read()
                    return response.status
                finally:
                    conn.close()

            for url in (
                "/",
                "/api/events",
                "/readyz",
                "/metrics",
                "/dashboard.js",
                "/api/support-bundle",
                "/healthz",
            ):
                assert status(url) == 401
            bearer = "Bearer " + token
            assert status("/api/support-bundle", bearer) == 200
            assert status("/", bearer, bearer) == 401
            assert status("/?token=" + token) == 401
            assert status("/", "Basic invalid") == 401
            assert status("/", "Bearer " + "x" * 43) == 401
            assert (
                status(
                    "/", "Basic " + b64encode(("sentinel:" + token).encode()).decode()
                )
                == 200
            )
            assert (
                SentinelClient(
                    f"http://127.0.0.1:{server.server_port}", bearer_token=token
                ).health()["status"]
                == "ok"
            )
            path.write_text("c" * 43)
            assert status("/", bearer) == 401
            assert status("/", "Bearer " + "c" * 43) == 200
            path.write_text("")
            assert status("/", bearer) == 503
            path.unlink()
            assert status("/") == 503
        finally:
            server.shutdown()
            thread.join()


def test_invalid_token_file(tmp_path):
    path = tmp_path / "key"
    for value in ("", "a" * 257, "x" * 31, "x" * 40 + "\ny"):
        path.write_text(value)
        assert main(["ui", "--token-file", str(path)]) == 2
    path.write_text("x" * 40)
    assert main(["ui", "--host", "0.0.0.0", "--token-file", str(path)]) == 2


def test_support_bundle_privacy(tmp_path, monkeypatch, capsys):
    import json
    from sentinel_core.enterprise_ui_commercial import collect_redacted_support_bundle

    config = {
        "MCP_SENTINEL_DB": "private-path",
        "MCP_SENTINEL_CUSTOM": "private-value",
        "MCP_SENTINEL_CLICKHOUSE_URL": "https://user:private-credential@example.invalid",
        "MCP_SENTINEL_METADATA_ONLY": "true",
    }
    for name, value in config.items():
        monkeypatch.setenv(name, value)
    bundle = collect_redacted_support_bundle(
        {**config, "nested": {"url": "private-value"}, "region": "private-region"}
    )
    assert "private-" not in json.dumps(bundle)
    assert bundle["config"]["MCP_SENTINEL_METADATA_ONLY"] == "true"
    assert main(["support-bundle"]) == 0
    stdout = capsys.readouterr().out
    assert "private-" not in stdout
    assert json.loads(stdout)["config"]["MCP_SENTINEL_CUSTOM"] == "[REDACTED]"
    output = tmp_path / "diagnostics.json"
    args = ["support-bundle", "--out", str(output)]
    assert main(args) == 0
    assert "private-" not in output.read_text()
    output.write_text("preserve")
    assert main(args) == 2 and output.read_text() == "preserve"
