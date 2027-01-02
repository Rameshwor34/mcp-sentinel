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


def test_report_history_and_portable_baseline(tmp_path):
    source, settings, page, baseline, output = [
        tmp_path / name for name in ("data", "config", "report.html", "baseline", "out")
    ]
    data = fixture()
    data["rows"].pop(-3)
    source.write_text(json.dumps(data))
    settings.write_text(json.dumps(dict(feedback={"evt-90": "<script>"})))
    assert (
        main(
            [
                "trends",
                str(source),
                "--config",
                str(settings),
                "--html",
                str(page),
                "--baseline-out",
                str(baseline),
                "--out",
                str(output),
            ]
        )
        == 0
    )
    html = page.read_text(encoding="utf8")
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert html.count('class="gap"') == 1 and "Estimated retained" in html
    first = json.loads(output.read_text())
    assert first["retained_bytes"] > 0
    assert set(json.loads(baseline.read_text())) == {"baseline", "objective_history"}
    assert main(["trends", str(source), "--previous", str(baseline), "--freeze"]) == 0
    second = report(data, prior=first)
    assert second["alerts"][0]["feedback"] == "<script>"
    third = report(data, {"feedback": {"evt-90": "resolved"}}, second)
    assert [r["revision"] for r in third["feedback_ledger"]] == [1, 2]
    data["rows"][-1]["ts"] = "2026-01-12T00:00:00Z"
    assert any(row["change"] == -23 for row in report(data)["drift"])


def test_calendar_metrics():
    data = fixture()
    summary = report(data)
    assert summary["reset_preview"] == sorted(summary["baseline"])
    assert summary["dictionary"]["last_48_hours"].startswith("calls per hour")
    assert len(summary["last_48_hours"]) == 48 and len(summary["days"]) > 2
    assert summary["cardinality"][0] == ("trace_id", 24)
    assert summary["weekday_counts"][0] == [24]
    assert all(v["mad_ms"] >= 0 for v in summary["profiles"].values())
    assert summary["alerts"][0]["observed"] > summary["alerts"][0]["upper"]
