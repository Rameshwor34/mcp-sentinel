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
    assert "audit" not in second["exercises"]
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
    assert main(["docs","--root",str(tmp_path),"--verify"])==1
    assert report["broken"] and report["terminology"] and not report["verified"]
    assert "## sdk" in report["release_notes"]
