"""Offline SQLite maintenance, scheduled local snapshots and disposable benchmarks."""

from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import uuid

from .archive_review import reader, schema, timestamp
from .audit import AuditLedger
from .governance import ApprovalQueue
from .pinning import ManifestPinStore
from .models import utc_now_iso
from .trends import chart


GUIDE = {
    "seq": "Local insertion sequence",
    "event_id": "Event reference",
    "trace_id": "Request correlation",
    "ts": "UTC event timestamp",
    "agent_id": "Caller identity",
    "server_id": "Server alias",
    "tool_name": "Tool name",
    "method": "RPC method",
    "decision": "Recorded outcome",
    "rule_id": "Winning rule",
    "reasons_json": "Decision explanations",
    "manifest_sha256": "Tool definition digest",
    "pinned_match": "Manifest verification result",
    "session_taint_json": "Input classifications",
    "redacted_count": "Masked values",
    "args_redacted_json": "Filtered arguments",
    "gateway_latency_ms": "Gateway processing time in milliseconds",
    "prev_hash": "Previous event reference digest",
    "event_hash": "Digest of this event and its predecessor",
}


def history(path, source, row):
    if not path:
        return []
    if path.resolve() == source.resolve():
        raise ValueError("use a separate history file")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS maintenance_history(source TEXT,created TEXT,summary TEXT)"
        )
        db.execute(
            "INSERT INTO maintenance_history VALUES(?,?,?)",
            (str(source.resolve()), row["at"], json.dumps(row)),
        )
        return [
            json.loads(r[0])
            for r in db.execute(
                "SELECT summary FROM maintenance_history WHERE source=? ORDER BY rowid",
                (str(source.resolve()),),
            )
        ]


def health(
    source, *, log=None, verify=False, progress=None, rehearse=False, checkpoint=False
):
    start = time.perf_counter_ns()
    record = dict(at=utc_now_iso())
    if checkpoint:
        uri = source.resolve(strict=True).as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            busy, frames, written = db.execute(
                "pragma wal_checkpoint(passive)"
            ).fetchone()
            record["checkpoint"] = dict(
                busy=busy,
                frames=frames,
                checkpointed=written,
                pending=max(0, frames - written),
            )
    with reader(source) as db:
        version = db.execute("pragma user_version").fetchone()[0]
        record["version"] = version
        record["future_version"] = version > 0
        record["size"] = (
            db.execute("pragma page_size").fetchone()[0]
            * db.execute("pragma page_count").fetchone()[0]
        )
        record["integrity"] = [r[0] for r in db.execute("pragma quick_check")]
        tables = schema(db)
        if verify:
            if version > 0 or "security_events" not in tables:
                raise ValueError("expected Sentinel audit schema version 0")
            record["verification"] = AuditLedger.verify_connection(
                db, progress
            ).to_dict()
        if rehearse:
            if version > 0:
                raise ValueError("newer schema, migration refused")
            with tempfile.TemporaryDirectory() as root:
                copy = Path(root) / "rehearsal.db"
                with closing(sqlite3.connect(copy)) as dst:
                    db.backup(dst)
                steps = []
                for cls in (AuditLedger, ManifestPinStore, ApprovalQueue):
                    with reader(copy) as before:
                        initial = schema(before)
                    cls(copy)
                    with reader(copy) as after:
                        added = sorted(schema(after).keys() - initial.keys())
                    steps.append(
                        dict(
                            initializer=cls.__name__,
                            added=added,
                            completed=utc_now_iso(),
                        )
                    )
                record["migration_journal"] = steps
    record["reader_ms"] = (time.perf_counter_ns() - start) / 1e6
    previous = history(log, source, record)
    result = dict(
        current=record,
        history=previous,
        guide={
            r["name"]: GUIDE.get(r["name"], "Extension field")
            for r in tables.get("security_events", [])
        },
    )
    if len(previous) > 1:
        elapsed = (
            timestamp(record["at"]) - timestamp(previous[0]["at"])
        ).total_seconds()
        if elapsed > 0:
            daily = (record["size"] - previous[0]["size"]) * 86400 / elapsed
            result["projection"] = dict(
                bytes_per_day=daily,
                bytes_after_30_days=max(0, round(record["size"] + 30 * daily)),
                observed_seconds=elapsed,
            )
    return result


def snapshots(source, folder, count, interval):
    if count < 0 or interval < 0 or (count > 1 and interval <= 0):
        raise ValueError("invalid backup schedule")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    created = []
    for i in range(count):
        if i:
            time.sleep(interval)
        name = (
            datetime.now(timezone.utc).strftime("sentinel-%Y%m%dT%H%M%S")
            + "-"
            + uuid.uuid4().hex
            + ".sqlite"
        )
        final = folder / name
        fd, stage = tempfile.mkstemp(dir=folder, suffix=".partial")
        os.close(fd)
        try:
            with reader(source) as db, closing(sqlite3.connect(stage)) as dest:
                db.backup(dest)
                if dest.execute("pragma quick_check").fetchone()[0] != "ok":
                    raise ValueError("snapshot check failed")
                dest.execute("pragma journal_mode=delete")
            os.replace(stage, final)
            created.append(name)
        finally:
            Path(stage).unlink(missing_ok=True)
    return dict(
        created=created,
        catalog=[
            dict(name=p.name, bytes=p.stat().st_size, modified_ns=p.stat().st_mtime_ns)
            for p in sorted(folder.glob("sentinel-*.sqlite"))
            if p.is_file() and not p.is_symlink()
        ],
    )


def benchmark(count):
    if not 1 <= count <= 100000:
        raise ValueError("choose a bounded sample count")
    samples = []
    with tempfile.TemporaryDirectory() as root:
        with closing(sqlite3.connect(Path(root) / "trial.sqlite")) as db:
            db.execute("pragma journal_mode=wal")
            db.execute("create table trials(id integer primary key, value text)")
            for i in range(count):
                start = time.perf_counter_ns()
                db.execute("begin immediate")
                locked = time.perf_counter_ns()
                db.execute(
                    "insert into trials(value) values(?)", ("synthetic-" + str(i),)
                )
                written = time.perf_counter_ns()
                db.commit()
                samples.append(
                    dict(
                        operation="insert",
                        lock_wait_ns=locked - start,
                        write_ns=written - locked,
                        commit_ns=time.perf_counter_ns() - written,
                    )
                )
            rows = db.execute("select count(*) from trials").fetchone()[0]
    return dict(
        rows=rows,
        samples=samples,
        commit_chart=chart([s["commit_ns"] for s in samples]),
        max_lock_wait_ns=max(s["lock_wait_ns"] for s in samples),
    )
