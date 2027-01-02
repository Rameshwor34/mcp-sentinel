import json
import pytest

from cli.main import main
from sentinel_core.trends import report, fixture, chart


def test_behavior():
    data = fixture()
    config = dict(
        feedback={"evt-90": "confirmed"},
        minimum=5,
        series_limit=2,
        objective={"latency_ms": 100, "success_pct": 95},
    )
    for i, row in enumerate(data["rows"]):
        row["agent_id"] = chr(65 + i % 26)
        row["args_redacted"] = {"secret": "do-not-copy"}
    result = report(data, config, unit="s")
    assert len(result["series"]) == 2 and "other" in result["series"]
    assert "do-not-copy" not in json.dumps(result)
    assert result["counter_resets"] == ["evt-48"]
    assert result["slow"] == [dict(event="evt-90", latency=0.15)]
    assert result["remaining"] == 1
    assert result["alerts"][0]["feedback"] == "confirmed"
    assert result["session_lengths"] == {4: 24}
    assert len(result["roles"]["files"]) == 2
    assert max(v["longest_error_run"] for v in result["profiles"].values()) == 2
    assert result["median_argument_bytes"]
    assert len(result["sparkline"]) == 48
    assert result["new_in_session"] and result["adjacent"] and result["dormant_returns"]
    assert sum(result["hourly"]) == 96
    assert result["metrics"].startswith("# HELP")
    assert len(result["threshold_counts"]) == 3
    assert result["elapsed_ns"] > 0
    assert chart([0, None, 12]) == ". @"


def test_windows(tmp_path):
    demo = tmp_path / "demo"
    one = tmp_path / "one"
    two = tmp_path / "two"
    settings = tmp_path / "config"
    settings.write_text(
        json.dumps(
            dict(
                objective=dict(latency_ms=40, success_pct=99),
                exclude=[["2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"]],
            )
        )
    )
    assert main(["trends", "--example", "--out", str(demo)]) == 0
    assert main(["trends", str(demo), "--out", str(one)]) == 0
    assert main(["trends", str(demo), "--freeze"]) == 2
    assert main(["trends", str(demo), "--config", str(settings)]) == 2
    settings.write_text(json.dumps(dict(objective=dict(latency_ms=40, success_pct=99))))
    assert (
        main(
            [
                "trends",
                str(demo),
                "--previous",
                str(one),
                "--freeze",
                "--hours",
                "4",
                "--config",
                str(settings),
                "--out",
                str(two),
            ]
        )
        == 0
    )
    first, second = [json.loads(f.read_text()) for f in (one, two)]
    assert second["baseline"] == first["baseline"]
    assert second["summary"]["count"] == 4 and second["delta"]["count"] == -92
    assert len(second["objective_history"]) == 2
    assert any(
        v["confidence"] == "sparse"
        for v in report(fixture(), window=3)["profiles"].values()
    )
    with pytest.raises(ValueError):
        report(fixture(), window=-1)
