import copy
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from threading import Thread

from cli.main import main
from sentinel_core import contracts, server, governance
from sdks.python import mcp_sentinel_sdk as sdk

SPEC = json.loads(server.OPENAPI_SPEC.read_text(encoding="utf8"))


def test_loopback_contracts(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "demo.db"))

    def scan():
        return dict(configs_scanned=[], servers=[], findings=[], summary={})

    monkeypatch.setattr(server, "scan_local_clients", scan)
    monkeypatch.setattr(governance, "scan_local_clients", scan)
    with ThreadingHTTPServer(("127.0.0.1", 0), server.SentinelAPIHandler) as http:
        t = Thread(target=http.serve_forever, daemon=True)
        t.start()
        covered = []
        try:
            for path, methods in SPEC["paths"].items():
                response = methods["get"]["responses"]["200"]
                kind, body = next(iter(response["content"].items()))
                conn = HTTPConnection(*http.server_address, timeout=10)
                try:
                    conn.request("GET", path)
                    res = conn.getresponse()
                    content = res.read()
                    assert res.status == 200, path
                    assert res.getheader("Content-Type").split(";")[0] == kind
                    if kind == "application/json":
                        assert body["example"].keys() <= json.loads(content).keys(), (
                            path
                        )
                    covered.append("GET " + path)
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
    assert html.read_text().count("<details>") == len(SPEC["paths"])
    assert '"next_before"?: number | null' in ts.read_text()


def test_sdk_examples():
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
    for _, op in contracts.operations(SPEC):
        for response in op["responses"].values():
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
