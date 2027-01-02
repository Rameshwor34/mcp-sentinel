import json
import copy
import pytest

from cli.main import main
from sentinel_core.catalog_store import review
from sentinel_core.lock_review import inspect, upgrade, fixture, reconcile
from sentinel_core.enterprise_supply_threat import build_mcp_lockfile
from sentinel_core.models import ToolManifest
from sentinel_core.pinning import ManifestPinStore


def snapshot(limit):
    return {
        "tools": [
            {
                "name": "demo",
                "inputSchema": {"properties": {"x": {"maximum": limit}}},
                "outputSchema": {"type": "number", "maximum": limit},
                "annotations": {"readOnlyHint": limit == 1},
            }
        ],
        "resources": [{"uri": "file:///demo" + str(limit)}],
        "prompts": [{"name": "demo", "arguments": [{"name": "x" + str(limit)}]}],
    }


def test_pending_and_history(tmp_path):
    db = tmp_path / "pins.db"
    first = review(db, "local", candidate=snapshot(1))["pending"]
    assert ManifestPinStore(db).list_pins() == []
    with pytest.raises(ValueError):
        review(db, "local", accept=first["token"])
    review(db, "local", accept=first["token"], author="amy", comment="initial review")
    second = review(db, "local", candidate=snapshot(2))["pending"]
    assert second["diff"]["resources"]["added"] == ["file:///demo2"]
    assert second["diff"]["prompts"]["changed"]["demo"]
    assert second["diff"]["changed"]["demo"]["annotations"]["before"]["readOnlyHint"]
    assert second["diff"]["changed"]["demo"]["outputSchema"]["after"]["maximum"] == 2
    third = review(db, "local", candidate=snapshot(3))["pending"]
    with pytest.raises(ValueError, match="stale"):
        review(db, "local", accept=second["token"], author="a", comment="old")
    result = review(
        db,
        "local",
        accept=third["token"],
        author="amy",
        comment="widened",
        tool="demo",
        field="/properties/x",
        rehearse=True,
    )
    assert (
        result["server"] == "local" and result["timeline"][-1]["comment"] == "widened"
    )
    assert result["rehearsal"] == {"matches": True, "count": 1}
    assert [r["field"]["maximum"] for r in result["timeline"]] == [1, 3]
    assert ManifestPinStore(db).verify_tool(
        ToolManifest(
            "local", "demo", input_schema=snapshot(3)["tools"][0]["inputSchema"]
        )
    )[0]
    review(db, "local", candidate=snapshot(4))
    ManifestPinStore(db).pin_tool(ToolManifest("local", "other"))
    assert review(db, "local")["pending"]["stale"]


def test_lock_report(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    (tmp_path / "main.py").write_text("print(1)")
    a.write_text(
        json.dumps(
            {
                "servers": {
                    "app": {"command": "python", "args": ["main.py", "hide-this"]}
                }
            }
        )
    )
    b.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "app": {"command": "fallback"},
                    "two": {"command": "python"},
                }
            }
        )
    )
    report, base = inspect([b, a], root=tmp_path, budget=20)
    assert report["over_budget"] and report["deterministic"]
    assert report["dependencies"] == {"python": 2}
    assert report["sources"]["app"][0]["file"] == "$ROOT/a"
    assert report["scripts"][0]["bytes"] == 8
    assert "hide-this" not in json.dumps(base)
    lock = tmp_path / "lock"
    lock.write_text(json.dumps(base))
    args = [
        "locks",
        str(a),
        str(b),
        "--root",
        str(tmp_path),
        "--base",
        str(lock),
        "--frozen",
    ]
    assert main(args) == 0
    a.write_text(a.read_text().replace("hide-this", "new"))
    assert main(args) == 1
    base["servers"]["app"]["custom"] = 1
    result, partial = inspect([a], base, tmp_path, only=["app"], history=[base])
    assert "two" in partial["servers"]
    assert partial["servers"]["app"]["custom"] == 1
    assert "argument_digest" in result["changes"]["app"]
    assert result["first_seen"]["two"] == 1
    assert result["unused"] == ["two"]
    _, platform = inspect([a], base, tmp_path, overlay="linux")
    assert platform["servers"] == base["servers"]
    assert inspect([a], platform, tmp_path, overlay="linux")[0]["changes"] == {}
    assert "app" not in fixture(base, "app")["servers"]


def test_lock_merge(tmp_path, capsys):
    old = build_mcp_lockfile({"x": {"command": "a"}})
    base = upgrade(old)
    left, right = copy.deepcopy(base), copy.deepcopy(base)
    left["servers"]["b"] = base["servers"]["x"]
    right["servers"]["c"] = base["servers"]["x"]
    assert len(reconcile(base, left, right)["servers"]) == 3
    left["servers"]["x"] = {"left": 1}
    right["servers"]["x"] = {"right": 1}
    with pytest.raises(ValueError):
        reconcile(base, left, right)
    file = tmp_path / "bad"
    file.write_text("<<<<<<< HEAD\n{}\n=======\n")
    assert main(["locks", str(file)]) == 2
    assert "lines [1, 3]" in capsys.readouterr().err


def test_call_impact(tmp_path):
    initial = snapshot(3)
    initial["server_id"] = "local"
    initial["tools"].append({"name": "removed"})
    updated = snapshot(7)
    schema = updated["tools"][0]["inputSchema"]
    schema["required"] = ["x"]
    schema["properties"]["x"].update(default=2, enum=[1, 2])
    a, b, c, result = [tmp_path / k for k in ("old", "new", "calls", "impact")]
    a.write_text(json.dumps(initial))
    b.write_text(json.dumps(updated))
    c.write_text(
        json.dumps(
            [
                {"name": "demo", "arguments": {"note": "do-not-export"}},
                {"name": "demo", "arguments": {"x": 2}},
                {"name": "demo", "arguments": {"x": 1000}},
            ]
        )
    )
    assert (
        main(
            ["manifest-diff", str(a), str(b), "--corpus", str(c), "--out", str(result)]
        )
        == 0
    )
    report = json.loads(result.read_text())
    assert report["server_id"] == "local"
    diff = report["revisions"][0]
    assert diff["removed"] == ["removed"]
    assert diff["incompatible_calls"] == [
        dict(index=0, tool="demo", errors=[dict(path="", reason="missing x")])
    ]
    assert "do-not-export" not in result.read_text()
    changes = {r["keyword"]: r for r in diff["changed"]["demo"]["fields"]}
    assert changes["enum"]["change"] == "added"
    assert changes["maximum"]["range"] == "widened"
    assert "omitted" in changes["default"]["impact"]
    updated["server_id"] = "another"
    b.write_text(json.dumps(updated))
    assert main(["manifest-diff", str(a), str(b)]) == 2


def test_lock_upgrade_and_schema(tmp_path):
    old = build_mcp_lockfile({"demo": {"command": "python"}})
    old["private_key"] = "fictional"
    base, target, report, schema = [
        tmp_path / k for k in ("source", "target", "report", "schema")
    ]
    base.write_text(json.dumps(old))
    assert (
        main(
            [
                "locks",
                "--base",
                str(base),
                "--upgrade",
                "--write",
                str(target),
                "--out",
                str(report),
            ]
        )
        == 0
    )
    assert json.loads(base.read_text()) == old
    assert json.loads(target.read_text())["lockfileVersion"] == 2
    assert json.loads(report.read_text())["masked_categories"]["KEY_NAME"] == 1
    assert main(["locks", "--schema", "--out", str(schema)]) == 0
    assert json.loads(schema.read_text())["properties"]["lockfileVersion"]["const"] == 2
