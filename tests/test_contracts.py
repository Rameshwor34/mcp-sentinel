import copy
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from threading import Thread

from cli.main import main
from sentinel_core import contracts, server, governance
from sentinel_core.policy import PolicyEngine
from sdks.python import mcp_sentinel_sdk as sdk

SPEC = json.loads(server.OPENAPI_SPEC.read_text(encoding="utf8"))


def test_loopback_contracts(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "demo.db"))

    def scan():
        return dict(configs_scanned=[], servers=[], findings=[], summary={})

    monkeypatch.setattr(server, "scan_local_clients", scan)
    monkeypatch.setattr(governance, "scan_local_clients", scan)
    with ThreadingHTTPServer(("127.0.0.1", 0), server.SentinelAPIHandler) as http:
        token = "a" * 43
        http.token_file = tmp_path / "operator-token"
        http.token_file.write_text(token)
        http.policy_engine = PolicyEngine()
        t = Thread(target=http.serve_forever, daemon=True)
        t.start()
        covered = []
        try:
            for key, op in contracts.operations(SPEC):
                method, path = key.split(" ", 1)
                response = op["responses"]["200"]
                kind, body = next(iter(response["content"].items()))
                headers = {"Authorization": "Bearer " + token}
                payload = None
                if "requestBody" in op:
                    headers["Content-Type"] = "application/json"
                    example = op["requestBody"]["content"]["application/json"][
                        "example"
                    ]
                    payload = json.dumps(example).encode()
                conn = HTTPConnection(*http.server_address, timeout=10)
                try:
                    conn.request(method, path, payload, headers)
                    res = conn.getresponse()
                    content = res.read()
                    assert res.status == 200, key
                    assert res.getheader("Content-Type").split(";")[0] == kind
                    if key == "POST /api/policy/check":
                        assert json.loads(content) == body["example"]
                    elif kind == "application/json":
                        assert body["example"].keys() <= json.loads(content).keys(), key
                    covered.append(key)
                finally:
                    conn.close()
        finally:
            http.shutdown()
            t.join(2)
    result = contracts.inspect(SPEC, coverage=covered)
    assert result["untested"] == result["undocumented"] == result["unimplemented"] == []
    assert (
        result["client_routes"]["python_only"]
        == result["client_routes"]["typescript_only"]
        == []
    )


def test_policy_check_contract():
    path = "/api/policy/check"
    op = SPEC["paths"][path]["post"]
    assert set(op["responses"]) == {
        "200",
        "400",
        "401",
        "403",
        "404",
        "413",
        "415",
        "503",
    }
    assert op["security"] == [{"operatorToken": []}]
    request = op["requestBody"]["content"]["application/json"]
    assert (request["schema"]["minItems"], request["schema"]["maxItems"]) == (1, 500)
    report = contracts.inspect(SPEC)
    assert "GET " + path not in contracts.routes()
    raw = report["requests"]["POST " + path]
    head, body = raw.split("\r\n\r\n")
    assert head.startswith("POST /api/policy/check HTTP/1.1")
    assert "Authorization: Bearer <operator-token>" in head
    assert "Content-Type: application/json" in head
    assert f"Content-Length: {len(body.encode())}" in head
    assert json.loads(body) == request["example"]
    page = contracts.explorer(SPEC)
    assert "&lt;operator-token&gt;" in page and "read-notes" in page
    types = contracts.declarations(SPEC)
    assert "export type Request_checkPolicy_0 = Array<" in types
    assert '"expected_rule_id": string | null' in types


def test_contract_diff(tmp_path):
    changed = copy.deepcopy(SPEC)
    op = changed["paths"]["/healthz"]["get"]
    op["operationId"] = "listEvents"
    op["deprecated"] = True
    op["parameters"] = [{"name": "limit", "in": "query", "schema": {"type": "string"}}]
    fields = op["responses"]["200"]["content"]["application/json"]["schema"][
        "properties"
    ]
    fields.pop("service")
    fields["status"]["type"] = "number"
    fields["test"] = {"$ref": "#/missing"}
    op["summary"] = "<script>unsafe</script>"
    result = contracts.inspect(changed, SPEC, [])
    assert result["deprecated"] == ["GET /healthz"]
    assert result["duplicates"]["listEvents"] and result["unresolved"]
    assert result["conflicting_parameters"] == ["limit"]
    assert result["changes"]["removed_fields"] and result["changes"]["changed_types"]
    assert result["requests"]["GET /api/events"].startswith("GET /api/events?limit=100")
    assert "<script>" not in contracts.explorer(changed)
    html, ts = tmp_path / "api.html", tmp_path / "api.d.ts"
    assert main(["contract", "--html", str(html), "--types", str(ts)]) == 0
    assert html.read_text().count("<details>") == len(dict(contracts.operations(SPEC)))
    assert '"next_before"?: number | null' in ts.read_text()


def test_sdk_examples():
    assert all(sdk.compatibility(SPEC).values())
    assert sdk.compatibility(SPEC)["check_policy"]
    assert all(
        verb == "post"
        for path in sdk.POST_ROUTES.values()
        for verb in SPEC["paths"][path]
    )
    fixtures = {
        path: SPEC["paths"][path]["get"]["responses"]["200"]["content"][
            "application/json"
        ]["example"]
        for path in sdk.ROUTES.values()
    }
    with sdk.SentinelClient(transport=sdk.MemoryTransport(fixtures)) as client:
        assert client.health()["status"] == "ok"
        assert client.verify_audit()["valid"]
        assert client.enterprise_status()["compliance_frameworks"] == 15
        assert client.ciso_kpi()["total_calls"] == 0
        assert client.compliance_crosswalk()["frameworks_covered"] == 15


def test_status_and_pages():
    for key, op in contracts.operations(SPEC):
        for status, response in op["responses"].items():
            if (key, status) == ("POST /api/policy/check", "401"):
                assert "content" not in response
                continue
            assert all("example" in item for item in response["content"].values())
    previous = copy.deepcopy(SPEC)
    previous["paths"]["/healthz"]["get"]["responses"]["200"]["content"][
        "application/json"
    ]["example"]["status"] = "longer"
    data = contracts.inspect(SPEC, previous)
    assert any(n < 0 for n in data["changes"]["byte_delta"].values())
    assert data["version"] == SPEC["info"]["version"] and len(data["digest"]) == 64
    page = contracts.explorer(SPEC)
    assert "400 response" in page and "503 response" in page
    empty, mid, last = contracts.EVENT_PAGES
    with sdk.SentinelClient(
        transport=sdk.MemoryTransport({"/api/events?limit=1": empty})
    ) as client:
        assert list(client.events(1)) == []
    with sdk.SentinelClient(
        transport=sdk.MemoryTransport(
            {"/api/events?limit=1": mid, "/api/events?limit=1&before=2": last}
        )
    ) as client:
        assert [row["seq"] for row in client.events(1)] == [2, 1]
