from io import StringIO
import json
import sys
import pytest

from cli.main import main
from cli import offline


def test_scan_stdin(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "stdin",
        StringIO(
            json.dumps(
                {
                    "servers": {
                        "local": {
                            "command": "bash",
                            "args": ["secret-check"],
                            "env": {"X": "private-check"},
                        }
                    }
                }
            )
        ),
    )
    assert main(["scan", "--config", "-", "--json", "--fail-on-high"]) == 1
    output = capsys.readouterr().out
    assert json.loads(output)["configs_scanned"] == ["stdin"]
    assert "secret-check" not in output and "private-check" not in output


def test_manual(capsys, monkeypatch):
    with pytest.raises(SystemExit):
        main(["inventroy"])
    assert "sentinel inventory" in capsys.readouterr().err
    assert main(["manual", "--completion", "powershell"]) == 0
    assert "Register-ArgumentCompleter" in capsys.readouterr().out
    assert main(["manual", "--doctor"]) == 0
    assert json.loads(capsys.readouterr().out)["compatible"]
    assert main(["manual", "catalog", "--server".strip("-")]) == 0
    assert "OFFLINE.md" in capsys.readouterr().out
    monkeypatch.setattr("builtins.input", lambda _: "1")
    assert main(["manual", "--guide"]) == 0
    assert "sentinel " in capsys.readouterr().out


def test_profiles(tmp_path, capsys, monkeypatch):
    file = tmp_path / "profile"
    file.write_text('{"short":{"width":40,"table":true,"fields":["hubs"]}}')
    args = [
        "explore",
        "--profile-file",
        str(file),
        "--profile-name",
        "short",
        "--width",
        "35",
    ]
    assert main(args + ["--origins"]) == 0
    values = json.loads(capsys.readouterr().out)
    assert (
        values["width"]["source"] == "argument"
        and values["fields"]["source"] == "profile"
    )
    assert main(args + ["--timing", "--progress-log"]) == 0
    output = capsys.readouterr()
    assert "evaluate_ns" in output.err and "Starting" in output.err
    assert max(map(len, output.out.splitlines())) <= 35
    assert main(args + ["--quiet"]) == 0
    assert capsys.readouterr().out == ""
    assert (
        main(["catalog", "not-a-real-db", "--server", "private-check", "--reproduce"])
        == 0
    )
    assert "private-check" not in capsys.readouterr().out

    def interrupt(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(offline, "execute", interrupt)
    assert main(["explore"]) == 130
    assert "Interrupted explore" in capsys.readouterr().err
