import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import sqlite3

from cli.main import main
from sentinel_core.audit import AuditLedger
from sentinel_core.maintenance import benchmark, health, snapshots
from sentinel_core.models import Decision, SecurityEvent, utc_now_iso


def test_concurrent_ledger_and_backups(tmp_path, capsys):
    path = tmp_path / "live.db"
    ledger = AuditLedger(path)

    def append(i):
        ledger.append(
            SecurityEvent(
                str(i),
                "t",
                utc_now_iso(),
                "demo",
                "local",
                "read",
                "tools/call",
                Decision.ALLOW,
                "rule",
                [],
                "",
                True,
                [],
                0,
                {},
                1.0,
            )
        )

    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(append, range(40)))
    assert ledger.verify_chain().valid
    log = tmp_path / "maintenance.db"
    original = path.read_bytes()
    first = health(path, log=log, verify=True, rehearse=True)
    assert first["current"]["verification"]["total_events"] == 40
    assert first["current"]["migration_journal"][-1]["added"] == [
        "approval_reviews",
        "approvals",
    ]
    assert first["guide"]["event_id"] == "Event reference"
    assert original == path.read_bytes()
    append(44)
    second = health(path, log=log, checkpoint=True)
    assert len(second["history"]) == 2
    assert second["history"][0]["verification"]["valid"]
    assert second["current"]["reader_ms"] >= 0
    assert second["current"]["checkpoint"]["pending"] >= 0
    assert "projection" in second
    dest = tmp_path / "archive"
    result = snapshots(path, dest, 2, 0.01)
    assert len(set(result["created"])) == len(result["catalog"]) == 2
    for row in result["catalog"]:
        assert row["modified_ns"] > 0 and row["bytes"] > 0
        assert health(dest / row["name"], verify=True)["current"]["verification"][
            "valid"
        ]
    assert main(["maintenance", str(path), "--progress", "--verify"]) == 0
    assert "41/41" in capsys.readouterr().err
    folder = tmp_path / "case"
    assert main(["investigate", str(path), "--folder", str(folder)]) == 0
    assert "trace_id" in (folder / "timeline.html").read_text(encoding="utf8")
    assert json.loads((folder / "evidence.json").read_text())["range"] == [1, 41]
    assert "bookmarks" in (folder / "case.json").read_text()
    assert main(["investigate", str(path), "--folder", str(folder)]) == 2


def test_compatibility(tmp_path):
    file = tmp_path / "future.db"
    with closing(sqlite3.connect(file)) as db:
        db.execute("pragma user_version=10")
    assert main(["maintenance", str(file)]) == 1
    assert main(["maintenance", str(file), "--dry-run"]) == 2
    sample = benchmark(4)
    assert sample["rows"] == 4
    assert sample["max_lock_wait_ns"] >= 0
    assert len(sample["commit_chart"]) == 4
