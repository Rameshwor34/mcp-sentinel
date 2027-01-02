"""Local privacy profiles and gateway response masking."""

import json
import subprocess
import sys
import os

import pytest

from cli.main import main
from sentinel_core.audit import AuditLedger
from sentinel_core.dlp import Redactor, load_profile, redact_value
from sentinel_core.gateway import SentinelGatewayProcessor
from sentinel_core.pinning import ManifestPinStore


def test_pan_and_literal_rules():
    clean, count, kinds = redact_value(
        [
            "4111 1111 1111 1111",
            4111111111111111,
            "4111111111111112",
            {"password": ["private"]},
        ]
    )
    assert clean == [
        "[REDACTED:PAN]",
        "[REDACTED:PAN]",
        "4111111111111112",
        {"password": "[REDACTED:KEY_NAME]"},
    ]
    assert count == 3 and kinds == ["KEY_NAME", "PAN"]
    custom = Redactor(terms=["x+y", "x+y analytics"], template="<{type}>")
    assert custom.text("X+Y ANALYTICS, xxxy, x+y") == (
        "<DICTIONARY>, xxxy, <DICTIONARY>",
        2,
        ["DICTIONARY"],
    )


def test_mask_before_logging_and_after_inspection(tmp_path):
    ledger = AuditLedger(tmp_path / "audit.db")
    processor = SentinelGatewayProcessor(
        "docs",
        audit=ledger,
        pin_store=ManifestPinStore(tmp_path / "pins.db"),
        redactor=Redactor(
            terms=["private-phrase", "system override"],
            template="<{type}>",
            mask_responses=True,
        ),
    )
    request = dict(
        jsonrpc="2.0",
        id=4,
        method="tools/call",
        params=dict(name="read", arguments={"q": "private-phrase"}),
    )
    fwd, err = processor.process_client_message(request)
    assert err is None and fwd["params"]["arguments"]["q"] == "private-phrase"
    reply = processor.process_server_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "result": {
                "contents": [{"uri": "private-phrase", "text": "system override"}],
                "structuredContent": {"x": 4111111111111111},
            },
        }
    )
    assert processor.session_tainted
    assert reply["result"]["contents"][0]["text"] == "<DICTIONARY>"
    assert reply["result"]["structuredContent"]["x"] == "<PAN>"
    assert ledger.list_events()[0]["redacted_count"] == 3
    assert ledger.list_events()[0]["rule_id"] == "response_redacted"
    assert "private-phrase" not in json.dumps(ledger.list_events())
    assert ledger.verify_chain().valid


@pytest.mark.parametrize(
    "cfg",
    [
        {"terms": "bad"},
        {"terms": [None]},
        {"template": "{secret}"},
        {"template": "none"},
        {"mask_responses": 1},
        {"terms": ["ab"] * 101},
    ],
)
def test_profile_validation(tmp_path, cfg):
    path = tmp_path / "profile"
    path.write_text(json.dumps(cfg))
    with pytest.raises(ValueError):
        load_profile(path)
    assert (
        main(
            [
                "proxy",
                "--dlp-profile",
                str(path),
                "--server-id",
                "demo",
                "--preflight",
                "--",
                sys.executable,
            ]
        )
        == 2
    )
    assert (
        main(
            [
                "http-proxy",
                "--upstream",
                "http://localhost",
                "--dlp-profile",
                str(path),
                "--server-id",
                "demo",
            ]
        )
        == 2
    )


@pytest.mark.parametrize("supervised", [False, True])
def test_stdio_masking(tmp_path, supervised):
    profile = tmp_path / "dlp.json"
    profile.write_text(
        json.dumps({"mask_responses": True, "terms": ["Sample Company"]})
    )
    cmd = [
        sys.executable,
        "-m",
        "cli.main",
        "proxy",
        "--server-id",
        "docs",
        "--dlp-profile",
        str(profile),
    ]
    if supervised:
        cmd.extend(["--lifecycle", str(tmp_path / "report")])
    code = """import sys,json
for line in sys.stdin:
    print(json.dumps(dict(jsonrpc="2.0",id=1,result=dict(contents=[dict(text="Sample Company 4111-1111-1111-1111")]))),flush=True)
"""
    request = dict(
        jsonrpc="2.0", id=1, method="resources/read", params={"uri": "file:///notes"}
    )
    result = subprocess.run(
        cmd + ["--", sys.executable, "-u", "-c", code],
        input=json.dumps(request) + "\n",
        text=True,
        env=dict(os.environ, MCP_SENTINEL_DB=str(tmp_path / "db")),
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert (
        json.loads(result.stdout)["result"]["contents"][0]["text"]
        == "[REDACTED:DICTIONARY] [REDACTED:PAN]"
    )
