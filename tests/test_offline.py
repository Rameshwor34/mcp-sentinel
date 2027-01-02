import json
import os
import xml.etree.ElementTree as ET

import pytest

from cli.main import main
from sentinel_core.inventory import inventory, duplicates
from sentinel_core.transcript import analyze
from sentinel_core.catalog_review import review


def cli(*args):
    return main(list(map(str, args)))


def test_profile_tree(tmp_path):
    root = tmp_path / "home"
    snapshot = tmp_path / "inventory.json"
    assert cli("inventory", "--fixture", root, "--out", snapshot) == 0
    before = json.loads(snapshot.read_text())
    assert all(r["status"] == "empty" for r in before["diary"])
    assert "demo" in {r["profile"] for r in before["diary"]}
    assert cli("inventory", "--fixture", root) == 2
    work = root / "sub"
    work.mkdir()
    new = work / ".mcp.json"
    new.write_text('{"servers":{}}')
    (root / ".claude.json").unlink()
    updated = tmp_path / "next.json"
    assert (
        cli(
            "inventory",
            "--home",
            root,
            "--workspace",
            work,
            "--boundary",
            root,
            "--exclude",
            root / ".cursor",
            "--previous",
            snapshot,
            "--out",
            updated,
        )
        == 0
    )
    data = json.loads(updated.read_text())
    assert data["appeared"] == [str(new)]
    assert str(root / ".claude.json") in data["disappeared"]
    assert "excluded" in {r["status"] for r in data["diary"]}
    assert cli("inventory", "--workspace", root, "--boundary", work) == 2


def test_paths_and_names(tmp_path, monkeypatch):
    paths = [tmp_path / name for name in ("bin1", "bin2")]
    for folder in paths:
        folder.mkdir()
        (folder / "demo").touch()
    (paths[0] / "run.py").touch()
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, paths)))
    monkeypatch.delenv("DEMO_KEY", raising=False)
    cfg = tmp_path / "config.json"
    cfg.write_text(
        json.dumps(
            {
                "servers": {
                    "A/~": {
                        "command": "demo",
                        "args": ["run.py", "$" + "{env:DEMO_KEY}", "/home/demo/bin"],
                        "env": {"TOKEN": "private-value"},
                    },
                    "a/~": {},
                    "a\u200b": {},
                }
            }
        )
    )
    alias = tmp_path / "alias"
    alias.hardlink_to(cfg)
    result = inventory(files=[cfg, alias], workdirs=paths)
    assert result["case_collisions"] == [["A/~", "a/~"]]
    assert "private-value" not in json.dumps(result)
    assert result["diary"][1]["status"] == "alias"
    first, _, last = result["diary"][0]["entries"]
    assert first["pointer"] == "/servers/A~1~0"
    assert first["missing_environment"] == ["DEMO_KEY"]
    assert first["home_specific"]
    assert len(first["launchers"]) == 2
    assert [r["missing"] for r in first["scripts"]] == [False, True]
    assert last["invisible"][0]["code"] == "U+200B"


@pytest.mark.parametrize(
    "raw,status",
    [
        (b"\xff", "encoding"),
        (b"{", "syntax"),
        (b"[]", "invalid-root"),
        (b'{"serverList":[]}', "unknown"),
        (b'{"servers":[]}', "invalid-map"),
        (b'\xef\xbb\xbf{"servers":{}}', "empty"),
    ],
)
def test_bad_config(tmp_path, raw, status):
    path = tmp_path / "cfg"
    path.write_bytes(raw)
    assert inventory(files=[path])["diary"][0]["status"] == status
    limited = inventory(files=[path], budget=len(raw) - 1)
    assert limited["bytes_read"] == 0
    assert limited["diary"][0]["status"] == "budget"


def test_keys():
    assert list(duplicates('{"foo": {"a":"}", "a":1},\n"f\\u006fo":3}')) == [
        {"first": 1, "duplicate": 1},
        {"first": 1, "duplicate": 2},
    ]


def event(ms, side="client", **message):
    return json.dumps(
        {"ms": ms, "from": side, "message": {"jsonrpc": "2.0", **message}}
    )


def test_session(tmp_path):
    lines = [
        event(0, id=0, method="initialize", params={"protocolVersion": "a"}),
        event(
            1,
            "server",
            id=0,
            result={"protocolVersion": "b", "capabilities": {"tools": {}}},
        ),
        event(2, method="notifications/initialized"),
        event(3, id=1, method="tools/call", params={"_meta": {"progressToken": "x"}}),
        event(4, "server", id=1, method="ping"),
        event(5, id=1, result={}),
        event(
            6,
            "server",
            method="notifications/progress",
            params={"progressToken": "x", "progress": 2},
        ),
        event(
            7,
            "server",
            method="notifications/progress",
            params={"progressToken": "x", "progress": 1},
        ),
        event(8, method="notifications/cancelled", params={"requestId": 1}),
        event(10, "server", id=1, error={"code": -32602, "message": "secret"}),
        event(11, method="<unsafe>"),
    ]
    source = tmp_path / "session.jsonl"
    source.write_text("\n".join(lines))
    svg, out = tmp_path / "view.svg", tmp_path / "out.json"
    assert cli("transcript", source, "--svg", svg, "--out", out) == 0
    assert cli("transcript", source, "--svg", svg) == 2
    ET.parse(svg)
    assert "<unsafe>" not in svg.read_text()
    result = json.loads(out.read_text())
    assert result["phase"] == "active"
    assert result["handshake"]["version_note"]
    assert result["notifications"]["notifications/progress"] == 2
    assert result["methods"]["server/ping"] == 1
    assert result["handshake"]["capabilities"] == ["tools"]
    assert result["pairs"][-1] == dict(
        request=4, reply=10, elapsed_ms=7, after_cancel_ms=2
    )
    assert result["late_replies"] == 1
    assert result["issues"] == [dict(line=8, reason="non-increasing progress")]
    assert result["errors"] == {"-32602 invalid params": 1}
    assert result["progress"][0]["request"] == 4
    assert sum(result["frame_bytes_upper_bound"].values()) == len(lines)
    assert "secret" not in out.read_text()


def test_invalid_frames():
    data = analyze(
        [
            "{",
            "[]",
            event(1, id=3, method="tools/list", params={"cursor": "a"}),
            event(2, id=3, method="ping"),
            event(3, "server", id=3, result={}, error={}),
            event(4, id=4, method="tools/list", params={"cursor": "a"}),
        ]
    )
    assert data["pending_lines"] == [3, 6]
    assert data["malformed"] == {"json": 1, "envelope": 1}
    assert {
        "duplicate outstanding id",
        "activity before initialization",
        "repeated pagination cursor",
        "expected id and exactly one result or error",
    } <= {r["reason"] for r in data["issues"]}


def catalog(limit):
    return {
        "tools": [
            {
                "name": "=tool",
                "description": f"limit {limit}",
                "inputSchema": {
                    "type": "object",
                    "required": ["coun" if limit == 1 else "count"],
                    "properties": {
                        "count": {
                            "type": "integer",
                            "minimum": 2,
                            "maximum": limit,
                            "enum": [limit, "bad"],
                            "default": limit,
                            "examples": [0],
                        },
                        "a/b": {"$ref": "#/$defs/name"},
                    },
                    "$defs": {"name": {"type": "string", "format": "demo"}},
                },
            },
            {"name": str(limit), "inputSchema": {"type": "object"}},
        ]
    }


def test_catalog(tmp_path):
    a, b = [tmp_path / str(n) for n in (1, 4)]
    for path in (a, b):
        path.write_text(json.dumps(catalog(int(path.name))))
    csv = tmp_path / "fields.csv"
    assert cli("schema-review", a, "--csv", csv, "--search", "count") == 0
    assert "'=tool" in csv.read_text() and "a~1b" not in csv.read_text()
    report = review(catalog(1))
    assert report["references"][0]["found"]
    assert report["references"][0]["pointer"] == "/properties/a~1b"
    assert report["formats"] == {"demo": 1}
    assert report["max_depth"] == 1
    warnings = report["warnings"]
    assert any(w.get("unsupported") == "format" for w in warnings)
    assert any(w.get("suggestions") == ["count"] for w in warnings)
    assert any("contradiction" in w for w in warnings)
    assert {w.get("invalid") for w in warnings} >= {"default", "enum", "examples"}
    out = tmp_path / "diff.json"
    assert cli("manifest-diff", a, b, a, "--out", out) == 0
    data = json.loads(out.read_text())
    assert data["churn"] == [["1", 2], ["4", 2], ["=tool", 2]]
    diff = data["revisions"][0]
    assert diff["possible_renames"] == [["1", "4"]]
    assert diff["changed"]["=tool"]["words"] == ["- 1", "+ 4"]
    assert {r["keyword"] for r in diff["changed"]["=tool"]["fields"]} == {
        "maximum",
        "required",
        "default",
        "enum",
    }
    assert cli("manifest-diff", a, b, "--out", out) == 2


def test_dates_and_diagnostics(tmp_path):
    first, second, missing, bad = [
        tmp_path / k for k in ("first", "second", "missing", "bad")
    ]
    first.write_text('{"serverList":{}}')
    second.write_bytes(b'\xef\xbb\xbf{"servers":{}}')
    bad.write_bytes(b"{\xff}")
    for i, path in enumerate([first, second, bad]):
        os.utime(path, (1700000000 + i, 1700000000 + i))
    report = inventory(files=[missing, first, bad, second])
    assert [row["status"] for row in report["diary"]] == [
        "encoding",
        "empty",
        "unknown",
        "missing",
    ]
    broken, empty, unknown, _ = report["diary"]
    assert broken["byte"] == 1 and broken["reason"]
    assert empty["utf8_bom"]
    assert unknown["possible_keys"] == ["serverList"]
