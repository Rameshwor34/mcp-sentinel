"""CLI and operator-only loopback tests for the gateway policy fixture runner."""

from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from threading import Thread
import pytest

from cli.main import main
from sentinel_core.policy import policy_from_mapping
from sentinel_core.server import SentinelAPIHandler
from tools.site_model import freeze_example


def test_check_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "unused.db"))
    sample = freeze_example()
    policy = tmp_path / "policy.json"
    cases = tmp_path / "cases.json"
    policy.write_text(json.dumps(sample["profile"]))
    cases.write_text(json.dumps(sample["cases"]), encoding="utf-8-sig")
    cmd = ["policy-check", "--policy-file", str(policy), "--cases", str(cases)]
    assert main(cmd) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] and len(report["results"]) == 4
    assert report["coverage"]["percent"] == 100
    assert "payroll.csv" not in json.dumps(report)
    sample["cases"][1]["expect"] = "ALLOW"
    cases.write_text(json.dumps(sample["cases"]))
    assert main(cmd) == 1
    report = json.loads(capsys.readouterr().out)
    assert not report["results"][1]["ok"]
    assert report["results"][1]["actual"] == "DENY"
    policy.write_text(
        '{"default_allow_tools":false,"allowed_tools":["a"],"denied_tools":["a"]}'
    )
    assert main(cmd[:3]) == 1
    assert json.loads(capsys.readouterr().out)["lint"]
    for raw in [
        "null",
        '[{"id":1,"id":2}]',
        '["private"]',
        "[]",
        " " * (1024 * 1024 + 1),
    ]:
        cases.write_text(raw)
        assert main(cmd) == 2
        captured = capsys.readouterr()
        assert not captured.out and "private" not in captured.err
    assert not (tmp_path / "unused.db").exists()
    assert main(["ui", "--policy-file", str(policy)]) == 2


def test_authenticated_dry_run(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "unused.db"))
    sample = freeze_example()
    raw = json.dumps(sample["cases"])
    file = tmp_path / "token"
    token = "t" * 48
    file.write_text(token)
    with ThreadingHTTPServer(("127.0.0.1", 0), SentinelAPIHandler) as http:
        thread = Thread(target=http.serve_forever, daemon=True)
        thread.start()

        def post(body=raw, **extra):
            headers = {
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
                **extra,
            }
            conn = HTTPConnection(*http.server_address, timeout=5)
            try:
                conn.request("POST", "/api/policy/check", body, headers)
                response = conn.getresponse()
                data = response.read()
                assert token.encode() not in data and b"payroll.csv" not in data
                assert response.getheader("Cache-Control") == "no-store"
                return response.status, data
            finally:
                conn.close()

        try:
            assert post()[0] == 404
            http.policy_engine = policy_from_mapping(sample["profile"])
            assert post()[0] == 404
            http.token_file = file
            assert post(Authorization="Bearer invalid")[0] == 401
            assert post(Origin="https://example.invalid")[0] == 403
            assert post(Host="example.invalid")[0] == 403
            assert post(**{"Content-Type": "text/plain"})[0] == 415
            assert post(**{"Content-Length": "1048577"})[0] == 413
            for invalid in (
                "[]",
                "null",
                "[1e9999]",
                "[NaN]",
                raw.replace('"path":', '"path":"extra","path":'),
            ):
                assert post(invalid)[0] == 400
            status, body = post(Origin="http://127.0.0.1:" + str(http.server_port))
            assert status == 200 and json.loads(body)["ok"]
            file.write_text("n" * 48)
            assert post()[0] == 401
            file.unlink()
            assert post()[0] == 503
        finally:
            http.shutdown()
            thread.join()
    assert not (tmp_path / "unused.db").exists()


@pytest.mark.parametrize("bad", ["NaN", "Infinity", "1e309"])
def test_nonfinite_policy_rejected(tmp_path, bad):
    path = tmp_path / "in.json"
    path.write_text('{"default_allow_tools":true,"max_order_usd":' + bad + "}")
    assert main(["policy-check", "--policy-file", str(path)]) == 2
