import json
import pytest

from cli.main import main
from sentinel_core.graph import build_quantai_reference_graph
from sentinel_core.planner import solve, example, render


def test_scenarios(tmp_path):
    data = example()
    report = solve(data)
    assert (
        report["baseline"] == build_quantai_reference_graph().worst_case_blast_radius()
    )
    assert set(report["plans"]["standard"]["sensitivity"]) == {"0.95", "1.05"}
    assert report["plans"]["standard"]["curve"][0]["remaining_paths"]
    assert report["plans"]["standard"]["curve"][-1]["trace"][0]["reduction"] > 0
    assert report["manual"]["interrupted"] == ["report"]
    assert report["comparisons"] and not report["partial"]
    for plan in report["plans"].values():
        for point in plan["curve"]:
            assert point["utility"] <= point["budget"]
            assert point["acceptance"] == {"necessary": True}
            assert point["residual"] <= report["baseline"]
            assert len(point["trace"]) == len(point["cuts"])
    comparison = solve(data, json.loads(json.dumps(report)))
    assert comparison["plans"]["standard"]["changed_cuts"] == []
    path, html = tmp_path / "plan", tmp_path / "page.html"
    assert main(["plan", "--example", "--out", str(path)]) == 0
    assert main(["plan", str(path), "--html", str(html)]) == 0
    assert "__PAYLOAD__" not in html.read_text(encoding="utf8")
    assert solve(dict(data, timeout_ms=0))["partial"]


def test_protection_and_ties():
    graph = {
        "nodes": [
            dict(id="a", kind="Tool", label="A", untrusted=True),
            dict(id="b", kind="Tool", label="B"),
            dict(id="c", kind="Tool", label="C", sensitivity=1),
        ],
        "edges": [dict(src="a", dst="b", rel="X"), dict(src="b", dst="c", rel="X")],
    }
    data = dict(graph=graph, budgets=[2], target=0)
    result = solve(data)
    assert result["plans"]["standard"]["curve"][0]["trace"][0]["ties"] == [("b", "c")]
    weighted = dict(data, workflows=[dict(id="job", weight=0.2, path=["a", "b", "c"])])
    plan = solve(weighted)["plans"]["standard"]["curve"][0]
    assert plan["workflows_lost"] == {"job": 0.2}
    assert plan["redundant"] == []
    graph["nodes"][0]["label"] = "</script><script>alert(1)</script>"
    assert "</script><script>alert" not in render(data, result)
    data["workflows"] = [dict(id="critical", protected=True, path=["a", "b", "c"])]
    assert solve(data)["constraint_conflict"]
    with pytest.raises(ValueError):
        solve(dict(data, dependencies=[dict(cut=["a", "b"], requires=["b", "c"])]))
