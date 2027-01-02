from datetime import date
import json
import pytest

from cli.main import main
from sentinel_core.scan_review import review, glossary


def test_notes_exceptions_and_gate(tmp_path):
    path = tmp_path / "settings.json"
    secret = "sk-" + "x" * 25
    data = {
        "servers": {
            "View/~": {
                "command": "bash",
                "args": ["private-arg-canary"],
                "env": {"X/Y": secret},
                "permissions": {"read": True, "write": False},
            },
            "view/~": {"command": "sh"},
            "view/~\u200b": {"url": "http://example.invalid"},
        }
    }
    path.write_text(json.dumps(data))
    baseline = tmp_path / "initial.json"
    assert main(["review", str(path), "--out", str(baseline)]) == 0
    first = json.loads(baseline.read_text())
    assert (
        "private-arg-canary" not in baseline.read_text()
        and secret not in baseline.read_text()
    )
    assert first["coverage"] == {"reviewed": 3, "unreadable": 0}
    assert first["findings"][0]["pointer"] == "/servers/View~1~0/env/X~1Y"
    assert first["similar_names"][0]["differences"]
    assert first["permissions"][2]["invisible"][0]["code"] == "U+200B"
    assert first["permissions"][0]["declared"] == ["read"]
    assert len(first["clusters"][0]["ids"]) == 2
    ident = first["findings"][0]["id"]
    settings = {
        "owners": {str(tmp_path): "team"},
        "notes": {ident: "reviewed"},
        "exceptions": {
            key: {"reason": "test fixture", "expires": "2027-01-01"}
            for key in (ident, "stale")
        },
    }
    path.write_text(json.dumps(data, indent=4))
    masked = review([path], settings, first, today=date(2026, 12, 31))
    assert masked["unused"] == ["stale"]
    assert masked["findings"][-1]["suppressed"]
    assert masked["findings"][-1]["owner"] == "team"
    after = review([path], settings, masked, today=date(2027, 1, 1))
    assert after["introduced"] == [ident]
    assert after["findings"][-1]["expired"]
    assert after["findings"][-1]["note"] == "reviewed"
    settings["exceptions"][ident]["reason"] = " "
    with pytest.raises(ValueError):
        review([path], settings)
    args = ["review", str(path), "--gate", "--baseline", str(baseline)]
    assert main(args) == 0
    data["servers"]["new"] = {"command": "npx", "args": ["-y", "demo"]}
    path.write_text(json.dumps(data))
    assert main(args) == 1
    retest = review([path], server="new", rule="CONFIG_UNPINNED_NPX")
    assert retest["coverage"]["reviewed"] == 1
    assert len(retest["findings"]) == 1
    assert all(f["rule"] in glossary() for f in first["findings"])
    path.write_text("[]")
    assert main(args) == 2
    partial = review([path], baseline=first)
    assert partial["unverified"] and not partial["resolved"]


def test_removal(tmp_path):
    path = tmp_path / "cfg"
    path.write_text('{"mcpServers":{"a":{"command":"bash"}}}')
    first = review([path])
    path.write_text('{"mcpServers":{}}')
    assert review([path], baseline=first)["resolved"] == first["introduced"]


def test_regression_fixtures(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text(
        '{"servers":{"x":{"command":"bash","url":"http://example.invalid"}}}'
    )
    exceptions = {}
    for rule, row in glossary().items():
        if rule.startswith("CONFIG_SECRET_"):
            exceptions[rule] = dict(
                rule=rule,
                reason="fictional",
                expires="2030-01-01",
                fixture=json.loads(row["example"]),
            )
    result = review([path], {"exceptions": exceptions})
    assert len(result["regressions"]) == 8
    assert all(not r["passed"] for r in result["regressions"])
    assert "TEST" not in json.dumps(result)
    settings = tmp_path / "settings"
    settings.write_text(json.dumps({"exceptions": exceptions}))
    assert main(["review", str(path), "--settings", str(settings)]) == 1
    for case in exceptions.values():
        case["fixture"]["env"]["DEMO"] = "example"
    assert all(
        r["passed"] for r in review([path], {"exceptions": exceptions})["regressions"]
    )
    assert len(review([path], rule="CONFIG_SHELL_EXEC")["findings"]) == 1


def test_rating_explanation(tmp_path):
    path = tmp_path / "servers"
    path.write_text(
        json.dumps(
            {"servers": {"x": {"command": "bash", "url": "http://example.invalid"}}}
        )
    )
    findings = review([path])["findings"]
    assert len(findings) == 2
    for item in findings:
        assert item["severity"].upper() == "HIGH"
        assert item["reason"] == glossary()[item["rule"]]["reason"]
        assert item["confidence"] > 0.8 and item["evidence"]
    assert "shell" in next(
        f["reason"] for f in findings if f["rule"] == "CONFIG_SHELL_EXEC"
    )
