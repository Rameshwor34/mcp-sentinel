import json
import subprocess
import socket
import pytest

from cli.main import main
from sentinel_core import replay_study as rs


def test_no_execution_and_change_gate(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        pytest.fail("replay must not run tools or open sockets")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    settings = rs.example()
    data = rs.study([], settings)
    result = data["results"]["strict"]
    assert not data["passed"] and result["weighted"] == 2
    assert result["calendar"] == {"2026-01-02": 1}
    assert result["first"]["id"] == "example-1" and result["first"]["synthetic"]
    assert result["grid"]["ALLOW"]["DENY"] == 1
    assert result["rules"][0][0] == "default_deny_unlisted_tool"
    file = tmp_path / "settings"
    expected = tmp_path / "expected"
    assert main(["study", "--example", "--out", str(file)]) == 0
    assert main(["study", str(file), "--save-expected", str(expected)]) == 1
    settings["max_new_denials"] = 1
    file.write_text(json.dumps(settings))
    assert main(["study", str(file), "--golden", str(expected)]) == 0
    settings["candidates"]["strict"] = {}
    file.write_text(json.dumps(settings))
    assert main(["study", str(file), "--golden", str(expected)]) == 1


def test_interruption(monkeypatch, tmp_path):
    checkpoint = tmp_path / "state"
    config = dict(rs.example(), checkpoint_every=1)
    fn = rs.calculate

    def interrupt(engine, observation, settings):
        if observation[2]["event_id"] == "example-1":
            raise InterruptedError
        return fn(engine, observation, settings)

    monkeypatch.setattr(rs, "calculate", interrupt)
    with pytest.raises(InterruptedError):
        rs.study([], config, checkpoint)
    monkeypatch.setattr(rs, "calculate", fn)
    resumed = rs.study([], config, checkpoint)
    assert (
        resumed["resumed"] == 1
        and resumed["expected"] == rs.study([], config)["expected"]
    )
    config["seed"] = 11
    with pytest.raises(ValueError, match="changed"):
        rs.study([], config, checkpoint)


def test_sampling_and_filters():
    config = rs.example()
    template = config.pop("synthetic")[1]
    rows = [dict(template, event_id=str(i), session_taint=["news"]) for i in range(20)]
    rows[2]["decision"] = "DENY"
    rows[4]["decision"] = "REQUIRE_HITL"
    config.update(sample=4, exclude={"0": "maintenance"}, tools=["write_file"])
    result = rs.study(rows + [{"method": "tools/call"}], config)
    assert result["excluded"]["missing inputs"] == 1
    assert result["excluded"]["excluded: maintenance"] == 1
    assert result["selected"] == 4
    standard = result["results"]["standard"]
    assert standard["additional_reviews"] == 3
    assert {"2", "4"} <= standard["outcomes"].keys()
    assert rs.study(rows, config)["expected"] == result["expected"]
    with pytest.raises(ValueError):
        rs.study(rows, dict(config, sample=2))


def test_cohort_evidence():
    settings = rs.example()
    settings["from"] = "2026-01-02T00:00:00Z"
    settings["tools"] = ["write_file"]
    result = rs.study([], settings)
    assert result["excluded"]["time filter"] == 1
    assert result["ranking"] == ["standard", "strict"]
    assert (
        result["settings"]["tools"] == ["write_file"]
        and result["from_time"] == result["until_time"]
    )
    strict = result["results"]["strict"]
    assert strict["narratives"][0].startswith("write_file changed from ALLOW to DENY")
    assert len(strict["intervals"]) == 1
    del settings["from"]
    assert rs.study([], settings)["excluded"]["tool filter"] == 1
    del settings["tools"]
    assert len(rs.study([], settings)["results"]["strict"]["intervals"]) == 2
