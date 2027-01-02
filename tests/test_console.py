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


def test_template_and_pager(tmp_path, monkeypatch, capsys):
    assert (
        main(["manifest-diff", "foo", "bar", "--corpus", "calls", "--reproduce"]) == 0
    )
    assert (
        capsys.readouterr().out.strip()
        == "sentinel manifest-diff REPLACE_FILES REPLACE_FILES --corpus REPLACE_CORPUS"
    )
    assert (
        main(
            [
                "trends",
                "demo",
                "--hours",
                "4",
                "--unit",
                "s",
                "--config",
                "private",
                "--reproduce",
            ]
        )
        == 0
    )
    assert "--hours 4.0 --unit s --config REPLACE_CONFIG" in capsys.readouterr().out
    assert main(["manual", "--exits"]) == 0
    assert json.loads(capsys.readouterr().out)["130"] == "interrupted"
    assert main(["explore", "--fields", "hubs", "--plain"]) == 0
    raw = capsys.readouterr().out
    assert set(json.loads(raw)) == {"hubs"} and "\x1b" not in raw
    dest = tmp_path / "existing"
    dest.write_text("original")
    assert main(["explore", "--out", str(dest)]) == 2
    assert dest.read_text() == "original"
    capsys.readouterr()
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setenv("LINES", "6")
    prompts = []
    monkeypatch.setattr("builtins.input", lambda prompt: prompts.append(prompt) or "q")
    assert main(["explore", "--pager"]) == 0
    assert len(prompts) == 1 and len(capsys.readouterr().out.splitlines()) == 3
    with pytest.raises(SystemExit):
        main(["explore", "--help"])
    assert "Example: sentinel explore" in capsys.readouterr().out
