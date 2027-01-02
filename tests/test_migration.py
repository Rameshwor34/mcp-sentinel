import json
from pathlib import Path
import sys

import pytest

from cli.main import main
from sentinel_core import migration as m


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "servers.json"
    data = {
        "servers": {
            "-alpha": {
                "command": "python",
                "args": ["a b", '"quote"', r"\\demo"],
                "cwd": "src",
                "env": {"TOKEN": "private"},
            },
            "beta": {"command": "node"},
            "remote": {"url": "https://example.invalid"},
        }
    }
    path.write_bytes(
        (json.dumps(data, indent="\t") + "\n").replace("\n", "\r\n").encode("utf-8-sig")
    )
    return path


def content(path):
    return json.loads(path.read_bytes())["servers"]


def test_preview_apply_restore(config, tmp_path):
    original = config.read_bytes()
    journal = tmp_path / "private"
    preview = tmp_path / "preview"
    args = ["migrate", str(config), "--server=-alpha", "--journal", str(journal)]
    assert main([*args, "--out", str(preview)]) == 0
    assert config.read_bytes() == original
    assert "private" not in preview.read_text()
    assert main([*args, "--apply", str(preview)]) == 0
    edited = content(config)
    assert edited["beta"] == {"command": "node"}
    assert edited["-alpha"]["args"][7:] == ["python", "a b", '"quote"', r"\\demo"]
    assert edited["-alpha"]["cwd"] == "src"
    assert edited["-alpha"]["env"] == {"TOKEN": "private"}
    assert b'\r\n\t"servers"' in config.read_bytes()
    check = m.migrate([config])
    assert check["files"][0]["actions"][0]["current"]
    backup = next(journal.glob("*.json"))
    restore = m.migrate([config], restore=backup)
    m.migrate(
        [config], restore=backup, journal=journal, apply=True, previous=restore, keep=1
    )
    assert config.read_bytes() == original
    assert len(list(journal.glob("*.json"))) == 1


def test_change_guard_and_conflict(config, tmp_path):
    original = config.read_bytes()
    preview = m.migrate([config])
    journal = tmp_path / "journal"
    config.write_bytes(original + b" ")
    with pytest.raises(ValueError, match="preview"):
        m.migrate([config], journal=journal, apply=True, previous=preview)
    assert not journal.exists()
    config.write_bytes(original)
    receipt = m.migrate([config], journal=journal, apply=True, previous=preview)
    backup = Path(receipt["backups"][0])
    config.write_bytes(config.read_bytes().replace(b"private", b"updated"))
    conflict = m.migrate([config], restore=backup)
    assert conflict["files"][0]["conflicts"] == [
        {"name": "-alpha", "changed_fields": ["env"]}
    ]
    with pytest.raises(ValueError, match="conflict"):
        m.migrate(
            [config], restore=backup, apply=True, journal=journal, previous=conflict
        )
    assert "updated" not in json.dumps(conflict)


def test_preflight_and_stage(config, tmp_path):
    folder = tmp_path / "stage"
    bad = tmp_path / "bad"
    bad.write_text('{"servers":{},"servers":{}}')
    with pytest.raises(ValueError):
        m.migrate([config, bad], stage=folder)
    assert not folder.exists()
    with pytest.raises(ValueError):
        m.migrate([config], python=tmp_path / "missing")
    m.migrate([config], stage=folder)
    assert content(folder / config.name)["beta"]["command"] == sys.executable
    assert content(config)["beta"]["command"] == "node"


def test_interrupted(config, tmp_path, monkeypatch):
    preview = m.migrate([config])
    journal = tmp_path / "journal"
    original = config.read_bytes()

    def fail(*args):
        raise OSError("fixture")

    monkeypatch.setattr(m.os, "replace", fail)
    with pytest.raises(OSError):
        m.migrate([config], journal=journal, apply=True, previous=preview)
    assert config.read_bytes() == original
    assert not list(tmp_path.glob(".sentinel-stage-*"))
    assert m.migrate([config], journal=journal)["unfinished"]
    pending = next(journal.glob("*.pending"))
    assert m.recover(config, pending)["status"] == "unchanged"
    with pytest.raises(ValueError, match="unfinished"):
        m.migrate([config], journal=journal, apply=True, previous=preview)

    assert main(["migrate", str(config), "--recover", str(pending), "--finalize"]) == 0
    assert not pending.exists() and pending.with_suffix(".cancelled").exists()
    assert config.read_bytes() == original


def test_recover_after_write(config, tmp_path):
    journal = tmp_path / "journal"
    receipt = m.migrate(
        [config], journal=journal, apply=True, previous=m.migrate([config])
    )
    from pathlib import Path

    original = Path(receipt["backups"][0])
    pending = original.rename(original.with_suffix(".pending"))
    after = config.read_bytes()
    config.write_text("{}")
    assert main(["migrate", str(config), "--recover", str(pending)]) == 1
    with pytest.raises(ValueError):
        m.recover(config, pending, finalize=True)
    config.write_bytes(after)
    assert m.recover(config, pending)["status"] == "applied"
    assert m.recover(config, pending, finalize=True)["finalized"]
    assert config.read_bytes() == after and original.exists() and not pending.exists()


def test_echo():
    assert main(["migrate", "--echo"]) == 0
