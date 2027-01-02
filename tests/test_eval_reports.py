import json

from cli.main import DEFAULT_SUITE, main
from sentinel_core.eval_harness import load_suite, run_evaluation_suite


def test_shards():
    reports = [run_evaluation_suite(DEFAULT_SUITE, shard=(i, 3)) for i in range(1, 4)]
    cases = [case["id"] for report in reports for case in report["details"]]
    assert sorted(cases) == sorted(row["id"] for row in load_suite(DEFAULT_SUITE))
    assert main(["eval", "--shard", "0", "2"]) == 2


def test_eval_compare(tmp_path):
    first, second, diff = [tmp_path / name for name in ("first", "second", "diff")]
    assert main(["eval", "--report", str(first), "--profile"]) == 0
    data = json.loads(first.read_text())
    assert (
        sum(c["expected_allow"] for c in data["categories"].values()) == data["benign"]
    )
    assert sum(data["confusion_matrix"].values()) == data["total_cases"]
    assert all("f1" in c["metrics"] for c in data["categories"].values())
    low, high = data["metrics"]["fpr_wilson_95_ci"]
    assert low <= data["metrics"]["false_positive_rate"] <= high
    assert all(c["elapsed_ns"] > 0 for c in data["details"])
    case = data["details"][0]
    case["actual_blocked"] = not case["actual_blocked"]
    removed = data["details"].pop()
    second.write_text(json.dumps(data))
    assert main(["eval-diff", str(first), str(second), "--out", str(diff)]) == 0
    result = json.loads(diff.read_text())
    times = [row[1] for row in result["total_elapsed_ns"]]
    assert times == sorted(times, reverse=True)
    assert result["inconsistent"] == [case["id"]]
    assert result["changes"][0]["removed"] == [removed["id"]]
    assert result["changes"][0]["flipped"] == [case["id"]]
    assert main(["eval-diff", str(first)]) == 2
