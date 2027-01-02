import json
import pytest

from cli.main import main
from sentinel_core.workbench import analyze, template


def test_design(tmp_path):
    path = tmp_path / "demo.json"
    assert main(["design", "--example", "--out", str(path)]) == 0
    result = analyze(path, boolean=["tainted"], offsets=[0, 345], subject="demo")
    small, large = result["cases"]
    assert small["decision"] == "ALLOW"
    assert large["winner"] == "large-transfer"
    assert large["origin"] == "demo.json#/rules/0"
    assert large["bookmark"] and large["shadowed"] == ["routine"]
    assert large["changed_fields"] == ["args.amount"]
    assert large["offsets"]["345"].endswith("+05:45")
    assert [r["decision"] for r in small["truth_table"]] == ["ALLOW", "DENY"]
    assert result["groups"]["staff"] == ["demo"]
    assert result["thresholds"][2]["decision"] == "REQUIRE_HITL"
    assert result["hits"] == {"routine": 1, "large-transfer": 1}
    assert result["scope"]["bank::lookup"] == "DENY"
    assert result["overlap"]
    assert not result["failures"]
    assert (
        main(
            [
                "design",
                str(path),
                "--editor",
                str(tmp_path / "page.html"),
                "--format",
                str(tmp_path / "clean.json"),
            ]
        )
        == 0
    )


def test_includes(tmp_path, capsys):
    root = tmp_path / "root.json"
    part = tmp_path / "part.json"
    root.write_text('{"include":["part.json"]}')
    part.write_text('{"include":["root.json"]}')
    assert main(["design", str(root)]) == 2
    assert "root.json -> part.json -> root.json" in capsys.readouterr().err
    part.write_text('{"rules":[')
    assert main(["design", str(root)]) == 2
    assert "^" in capsys.readouterr().err
    data = template()
    data["rules"][0]["expires"] = "2026-01-01T00:00:00Z"
    data["rules"][1]["when"] = [["hour", "gt", 20]]
    data["rules"][1]["utc_offset_minutes"] = 180
    part.write_text(json.dumps(data))
    result = analyze(root)
    assert result["failures"] == ["large"]
    assert result["cases"][1]["trace"][0]["expired"]
    assert result["expiry"] and result["origins"]["routine"] == "part.json#/rules/1"
    assert main(["design", str(root)]) == 1
    data["rules"][1]["when"] = [["hour", "gt", "demo"]]
    part.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        analyze(root)


def test_lints(tmp_path):
    path = tmp_path / "rules"
    data = template()
    data["rules"].insert(0, dict(id="first", tool="*", effect="DENY"))
    data["rules"][2]["when"] = [["args.n", "gte", 4], ["args.n", "lt", 3]]
    data["groups"]["unused"] = []
    path.write_text(json.dumps(data))
    result = analyze(path)
    assert result["unused_groups"] == ["unused"]
    assert {w["reason"] for w in result["warnings"]} >= {
        "missing owner",
        "contradictory conditions",
        "shadowed in inventory",
        "unknown variable",
    }
    assert result["cases"][0]["missing"] == ["args.n"]
