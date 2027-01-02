from contextlib import closing
import json
import sqlite3
import pytest

from cli.main import main
from sentinel_core import quality, learning


def test_rehearsal(tmp_path):
    registry = tmp_path / "seeds.db"
    before = quality.rehearsal(seed=17, registry=registry)
    assert before["passed"]
    assert before["provenance"]["suite_digest"] and before["checks"]["deterministic"]
    assert (
        before["measurements"]["machine"] and before["measurements"]["elapsed_ns"] > 0
    )
    assert quality.Clock().advance(1.5) == 1.5
    rows = quality.generated(17, 30)
    assert rows == sorted(rows, key=lambda item: (item["ms"], item["id"]))
    assert quality.exercise(before["smallest_refusal"])[-1] is False
    assert all(
        row["missing"] is not None for row in before["fixtures"]["coverage"].values()
    )
    with closing(sqlite3.connect(registry)) as db:
        row = db.execute("select record from run_seeds").fetchone()
        assert json.loads(row[0])["seed"] == 17
    before["measurements"]["peak_bytes"] = 1
    assert not quality.rehearsal(seed=17, previous=before)["passed"]
    assert quality.shrink([0, 1, 2, 3], lambda items: 2 in items) == [2]
    with pytest.raises(ValueError):
        quality.Clock().advance(-1)
    case = {"id": "a", "kind": "benign", "expected_block": False}
    assert quality.normalize([case, dict(case, id="b")])["duplicates"] == [["a", "b"]]


def test_learning(tmp_path):
    progress = tmp_path / "progress.json"
    first = learning.sandbox("audit", progress)
    assert first["passed"] and first["removed"]
    second = learning.sandbox(progress=progress)
    assert first["exercises"]["audit"]["timeline"][-1]["decision"] == "DENY"
    assert "audit" not in second["exercises"]
    assert second["exercises"]["manifest"]["diff"]["changed"]["lookup"]["fields"][0][
        "values"
    ] == ["region"]
    assert second["exercises"]["graph"]["routes"][0]["nodes"] == [
        "caller",
        "viewer",
        "source",
    ]
    assert second["exercises"]["policy"]["cases"][1]["decision"] == "REQUIRE_HITL"
    assert set(second["completed"]) == set(learning.LESSONS)
    assert main(["learn", "--progress-file", str(progress)]) == 0


def test_docs(tmp_path):
    result = learning.check_docs(query=["manifest", "drift"], verify=True)
    assert result["matches"]
    assert not result["broken"] and not result["terminology"]
    assert set(result["verified"]) == learning.SAFE and all(result["verified"].values())
    doc = tmp_path / "doc.md"
    doc.write_text(
        "[bad](missing.md)\nRCBO\n\x60\x60\x60\npython -m cli.main ui\n\x60\x60\x60\n"
    )
    changes = tmp_path / "notes"
    changes.mkdir()
    (changes / "sdk.42.md").write_text("Updated client")
    report = learning.check_docs(tmp_path, fragments=changes, verify=True)
    assert main(["docs", "--root", str(tmp_path), "--verify"]) == 1
    assert report["broken"] and report["terminology"] and not report["verified"]
    assert "## sdk" in report["release_notes"]


def test_trial_detects_residue_and_reports_gaps(tmp_path, monkeypatch):
    run = quality.run_evaluation_suite

    def residue(*args, **kwargs):
        (kwargs["scratch"] / "unexpected").touch()
        return run(*args, **kwargs)

    monkeypatch.setattr(quality, "run_evaluation_suite", residue)
    page = tmp_path / "coverage.html"
    output = tmp_path / "result"
    assert (
        main(["rehearse", "--repeats", "1", "--out", str(output), "--html", str(page)])
        == 1
    )
    report = json.loads(output.read_text())
    assert not report["checks"]["empty_before_cleanup"]
    assert report["checks"]["temporary_directory_removed"]
    assert page.read_text().count('class="missing"') == sum(
        len(row["missing"]) for row in report["fixtures"]["coverage"].values()
    )


def test_guide():
    from sentinel_core.server import OPENAPI_SPEC

    guide = OPENAPI_SPEC.with_name("LEARNING.md").read_text(encoding="utf8")
    for section in (
        "Discovery and configuration",
        "Decision glossary",
        "Troubleshooting by symptom",
        "Local privacy map",
        "Uninstall checklist",
        "Contributor ownership and starter work",
    ):
        assert section in guide
    assert "utility cost of 0.6" in guide and "0.09" in guide
    assert "sentinel_core/gateway.py" in guide and "test_offline.py" in guide
    assert (
        len(
            guide.split("## Uninstall checklist")[1].split("##")[0].strip().splitlines()
        )
        >= 5
    )
