import json
import pytest

from cli.main import main
from sentinel_core.incidents import board, markdown

ROWS = [
    dict(
        event_id="e",
        server_id="s",
        tool_name="tool",
        trace_id="t",
        decision="DENY",
        ts="2026-01-01T00:00:00Z",
    )
]
CREATE = dict(
    action="create", events=["e"], title="Demo issue", owner="team", actor="alice"
)


def test_lifecycle(tmp_path):
    path = tmp_path / "records.db"

    def apply(**kwargs):
        return board(
            path,
            change=dict(actor="alice", id=key, version=version, **kwargs),
            now="2026-01-01T00:01:00Z",
        )

    state = board(path, change=CREATE, rows=ROWS, now="2026-01-01T00:00:10Z")
    key = state["changed"]
    version = 1
    assert state["cases"][0]["severity"] == "high"
    assert board(path, exercise=True)["cases"] == []
    apply(action="advance", to="investigating")
    with pytest.raises(ValueError, match="stale"):
        apply(action="note", text="old version")
    version += 1
    with pytest.raises(ValueError, match="incomplete"):
        apply(action="advance", to="contained")
    for kind, to in (("containment", "contained"), ("recovery", "recovered")):
        apply(action="task", kind=kind, text=kind)
        version += 1
        apply(action="complete", text=kind)
        version += 1
        apply(action="advance", to=to)
        version += 1
    apply(action="task", kind="followup", text="review", due="2026-01-02")
    version += 1
    with pytest.raises(ValueError, match="unresolved"):
        apply(action="advance", to="closed")
    assert board(path)["followups"][0]["task"] == "review"
    apply(action="complete", text="review")
    version += 1
    apply(action="factor", text="configuration")
    version += 1
    apply(action="advance", to="closed")
    archive = board(path, archived=True, search="TOOL", since="2026-01-01T00:00:15Z")
    case = archive["cases"][0]
    assert (
        case["owner"] == "team"
        and case["assets"] == ["s", "tool"]
        and case["traces"] == ["t"]
    )
    assert case["history"][-1]["actor"] == "alice" and case["history"][-1]["time"]
    assert archive["runbook"].startswith("file:") and archive["runbook"] in markdown(
        archive, key
    )
    assert case["intervals"]["detection"] == 10
    assert case["elapsed_seconds"] == 50
    assert not case["blockers"]
    assert archive["recurrence"][0]["factor"] == "configuration"
    assert archive["handoff"][0]["action"] == "advance"
    assert "[x] review" in markdown(archive, key)
    second = board(path, change=CREATE, rows=ROWS)
    assert second["cases"][1]["related"] == [key]
    linked = board(
        path,
        change=dict(
            action="link", id=second["changed"], actor="a", version=1, other=key
        ),
    )
    assert linked["cases"][1]["duplicates"] == [key]


def test_exercise_cli(tmp_path, capsys):
    db = tmp_path / "case.db"
    event = tmp_path / "audit.json"
    event.write_text(json.dumps(dict(rows=ROWS)))
    change = tmp_path / "change.json"
    change.write_text(json.dumps(CREATE))
    args = ["incidents", str(db), "--exercise"]
    assert main(args + ["--change", str(change), "--alerts", str(event)]) == 0
    key = json.loads(capsys.readouterr().out)["changed"]
    report = tmp_path / "review.md"
    assert main(args + ["--postmortem", key, str(report)]) == 0
    assert "Demo issue" in report.read_text()
    assert not board(db)["cases"]
