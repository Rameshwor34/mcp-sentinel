"""Exercise identical authenticated dry runs with three local SDKs."""

from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
from threading import Thread

import pytest

from sdks.python.mcp_sentinel_sdk import SentinelClient
from sentinel_core.policy import policy_from_mapping
from sentinel_core.policy_checks import check_policy
from sentinel_core.server import SentinelAPIHandler
from tools.site_model import freeze_example

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(
    not shutil.which("go") or not shutil.which("node"), reason="Needs Go and Node"
)
def test_sdk_interop(tmp_path, monkeypatch):
    node_version = subprocess.check_output(
        ["node", "-p", "process.versions.node"], text=True
    )
    if tuple(map(int, node_version.split(".")[:2])) < (22, 18):
        pytest.skip("Requires Node with native TypeScript support")
    monkeypatch.setenv("MCP_SENTINEL_DB", str(tmp_path / "unused.db"))
    token = secrets.token_urlsafe(32)
    sample = freeze_example()
    cases = sample["cases"]
    cases.extend(
        [
            dict(
                id="pin drift",
                server_id="docs",
                tool_name="read_document",
                expect="DENY",
                pinned_match=False,
            ),
            dict(
                id="unexpected verdict",
                server_id="docs",
                tool_name="write_document",
                arguments={"text": "private example"},
                expect="ALLOW",
            ),
        ]
    )
    with ThreadingHTTPServer(("127.0.0.1", 0), SentinelAPIHandler) as http:
        url = f"http://127.0.0.1:{http.server_port}"
        http.token_file = tmp_path / "token"
        http.token_file.write_text(token)
        http.policy_engine = policy_from_mapping(sample["profile"])
        expected = check_policy(http.policy_engine, cases)
        assert not expected["ok"] and expected["results"][-1]["ok"] is False
        assert all(item["ok"] for item in expected["results"][:-1])
        thread = Thread(target=http.serve_forever, daemon=True)
        thread.start()
        try:
            with SentinelClient(url, bearer_token=token) as python_client:
                assert python_client.check_policy(cases) == expected
            for command in (
                ["go", "run", str(ROOT / "tests/interop/client.go")],
                ["node", str(ROOT / "tests/interop/client.mjs")],
            ):
                result = subprocess.run(
                    command,
                    cwd=ROOT / "sdks/go",
                    text=True,
                    input=json.dumps(dict(url=url, token=token, cases=cases)),
                    env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local"),
                    capture_output=True,
                    timeout=120,
                )
                assert token not in result.stdout + result.stderr
                assert "private example" not in result.stdout + result.stderr
                assert result.returncode == 0, result.stderr
                assert json.loads(result.stdout) == expected
        finally:
            http.shutdown()
            thread.join()
    assert not (tmp_path / "unused.db").exists()
