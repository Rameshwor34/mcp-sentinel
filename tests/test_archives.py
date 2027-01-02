import json
import sqlite3
import xml.etree.ElementTree as ET
from contextlib import closing

import pytest

from cli.main import main
from sentinel_core.archive_review import reader, storage
from sentinel_core.audit import AuditLedger
from sentinel_core.models import Decision, SecurityEvent
from sentinel_core.graph_review import explore, fixture


def cli(*args):
    return main(list(map(str, args)))


GRAPH = """
node a Tool "A & B"
node b Tool
node k Credential
node z Agent
edge a Uses k
edge b Uses k
edge b Calls a
edge a Calls b
"""


def test_graph(tmp_path):
    source = tmp_path / "graph.txt"
    source.write_text(GRAPH)
    xml, report = tmp_path / "view.graphml", tmp_path / "report.json"
    old = tmp_path / "previous.json"
    old.write_text(json.dumps(fixture("node a Tool")))
    assert (
        cli(
            "explore",
            "--fixture",
            source,
            "--start",
            "b",
            "--target",
            "k",
            "--graphml",
            xml,
            "--out",
            report,
            "--previous",
            old,
        )
        == 0
    )
    data = json.loads(report.read_text())
    assert data["hubs"][0][1] == 2
    assert "uses" in data["routes"][0]["explanation"]
    assert data["adjacency"][0]["evidence"]
    assert data["cycles"] == [["a", "b"]]
    assert data["components"] == [["a", "b", "k"], ["z"]]
    assert data["shared_credentials"] == {"k": ["a", "b"]}
    assert data["isolated"] == ["z"]
    assert data["upstream"] == ["a"]
    assert data["neighborhood"] == {"a": 1, "b": 0, "k": 1}
    assert data["added"] == ["b", "k", "z"]
    assert [r["nodes"] for r in data["routes"]] == [["b", "k"], ["b", "a", "k"]]
    assert len(ET.parse(xml).findall(".//{*}edge")) == 4
    assert explore(fixture(GRAPH), relations=["Uses"])["cycles"] == []
    assert cli("explore", "--start", "unknown") == 2
    assert (
        cli("explore", "--start", "agent:quant_alpha", "--target", "tool:submit_order")
        == 0
    )


def test_graph_depth():
    data = fixture(
        "\n".join(
            [f"node {i} Tool" for i in range(1200)]
            + [f"edge {i} calls {i + 1}" for i in range(1199)]
        )
    )
    result = explore(data, start="1199", hops=2)
    assert len(result["upstream"]) == 1199
    assert result["cycles"] == []
    assert result["neighborhood"]["1197"] == 2


def test_archive(tmp_path):
    path = tmp_path / "archive.db"
    assert cli("investigate", path) == 2 and not path.exists()
    ledger = AuditLedger(path)
    for i, minute in enumerate([1, 5, 4, 7]):
        ledger.append(
            SecurityEvent(
                str(i),
                "t",
                "2025-05-01T01:0%d:00Z" % minute,
                "agent",
                "server",
                "demo",
                "tools/call",
                Decision.ALLOW,
                "rule",
                ["secret"],
                "",
                True,
                [],
                0,
                {"value": "secret"},
                1.5,
            )
        )
    original = path.read_bytes()
    case = tmp_path / "case.json"
    case.write_text(
        json.dumps(
            {
                "filters": {"server_id": "server"},
                "questions": ["Why?"],
                "bookmarks": ["1"],
                "notes": "private",
            }
        )
    )
    handoff, out = tmp_path / "handoff.json", tmp_path / "report.json"
    assert (
        cli(
            "investigate",
            path,
            "--case",
            case,
            "--anchor",
            "2025-05-01T01:05:01Z",
            "--neighbors",
            1,
            "--trace",
            "t",
            "--handoff",
            handoff,
            "--out",
            out,
        )
        == 0
    )
    result = json.loads(out.read_text())
    assert result["query_plan"]
    assert result["nearest"] == 2
    assert result["traces"] == {"t": [1, 2, 3]}
    assert result["rows"][1]["bookmarked"]
    assert result["rows"][1]["offset_seconds"] == -1
    assert result["gaps"][0]["seconds"] == 240
    assert result["regressions"][0]["seconds"] == -60
    assert result["monthly_jsonl_bytes"]["2025-05"] > 0
    assert result["methods"] == {"tools/call": 3}
    assert json.loads(handoff.read_text()) == {
        "questions": ["Why?"],
        "events": [{"seq": i + 1, "event_id": str(i)} for i in range(3)],
    }
    assert "secret" not in out.read_text() and "private" not in out.read_text()
    assert cli("investigate", path, "--neighbors", 1) == 2
    with reader(path) as db, pytest.raises(sqlite3.OperationalError):
        db.execute("delete from security_events")
    assert (
        cli("storage-review", path, "--rehearse", "--out", tmp_path / "storage.json")
        == 0
    )
    stats = json.loads((tmp_path / "storage.json").read_text())
    assert stats["database_bytes"] > 0 and (
        stats["object_bytes"] is None or stats["object_bytes"]["security_events"] > 0
    )
    assert stats["rehearsal"] == {"schema_matches": True, "integrity": ["ok"]}
    assert "idx_events_ts" in {row["name"] for row in stats["indexes"]}
    assert path.read_bytes() == original


def test_schema_diff(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    with closing(sqlite3.connect(a)) as db:
        db.executescript(
            "create table parent(id integer primary key);"
            "create table child(f integer references parent(id));"
            "insert into child values(5);"
        )
    with closing(sqlite3.connect(b)) as db:
        db.execute("create table parent(name text)")
    report = storage(a, b, minimum_free=10**30)
    assert report["low_space"]
    assert report["schema_delta"] == {
        "added": ["child"],
        "removed": [],
        "changed": ["parent"],
    }
    assert report["foreign_key_errors"][0]["table"] == "child"
