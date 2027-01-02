"""Read-only audit monitoring with optional external Merkle checkpoints."""

import hashlib
import re
import json
import shutil
import sqlite3
import time
from datetime import datetime, timezone

from .archive_review import reader
from .audit import AuditLedger


def merkle_root(db, count):
    """Ordered SHA-256 tree with leaf/node prefixes and unpaired nodes promoted."""
    levels = []
    for (digest,) in db.execute(
        "SELECT event_hash FROM security_events ORDER BY seq LIMIT ?", (count,)
    ):
        node = hashlib.sha256(b"\x00" + bytes.fromhex(digest)).digest()
        level = 0
        while level < len(levels) and levels[level] is not None:
            node = hashlib.sha256(b"\x01" + levels[level] + node).digest()
            levels[level] = None
            level += 1
        if level == len(levels):
            levels.append(node)
        else:
            levels[level] = node
    root = None
    for node in levels:
        if node is not None:
            root = (
                node if root is None else hashlib.sha256(b"\x01" + node + root).digest()
            )
    if root is None:
        raise ValueError("Empty history")
    return root.hex()


def load_checkpoint(path):
    with path.open("rb") as stream:
        data = stream.read(1025)
    if len(data) > 1024:
        raise ValueError("Oversized checkpoint")
    record = json.loads(data)
    if (
        not isinstance(record, dict)
        or set(record) != {"format", "events", "root"}
        or record["format"] != "sentinel-merkle-v1"
        or type(record["events"]) is not int
        or not 1 <= record["events"] <= 2**63 - 1
        or not isinstance(record["root"], str)
        or not re.fullmatch("[a-f0-9]{64}", record["root"])
    ):
        raise ValueError("Invalid checkpoint")
    return record


def inspect(path, previous=None, minimum_free=0, *, anchor=None, export=None):
    with reader(path) as db:
        result = AuditLedger.verify_connection(db)
        total = result.total_events
        status = "intact"
        checkpoint = None
        if not result.valid:
            status = "broken"
        elif previous and (
            total < previous[0]
            or db.execute(
                "SELECT event_hash FROM security_events ORDER BY seq LIMIT 1 OFFSET ?",
                (previous[0] - 1,),
            ).fetchone()[0]
            != previous[1]
        ):
            status = "history_changed"
        elif anchor is not None and (
            total < anchor["events"]
            or merkle_root(db, anchor["events"]) != anchor["root"]
        ):
            status = "checkpoint_mismatch"
        elif not total:
            status = "empty"
        else:
            checkpoint = (
                total,
                db.execute(
                    "SELECT event_hash FROM security_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()[0],
            )
            if export is not None:
                record = dict(
                    format="sentinel-merkle-v1",
                    events=total,
                    root=merkle_root(db, total),
                )
                with export.open("x", encoding="ascii") as stream:
                    json.dump(record, stream)
    free = shutil.disk_usage(path.resolve(strict=True).parent).free
    return dict(
        status=status,
        events=total,
        broken_index=result.broken_at_index if not result.valid else None,
        free_bytes=free,
        low_space=free < minimum_free,
        healthy=status == "intact" and free >= minimum_free,
    ), checkpoint


def monitor(args):
    if args.minimum_free < 0:
        return 2
    if args.daily and args.save_checkpoint:
        return 2
    previous = None
    anchor = None
    while True:
        try:
            if args.checkpoint and anchor is None:
                anchor = load_checkpoint(args.checkpoint)
            report, checkpoint = inspect(
                args.source,
                previous,
                args.minimum_free,
                anchor=anchor,
                export=args.save_checkpoint,
            )
            if anchor:
                report["checkpoint_events"] = anchor["events"]
            if args.save_checkpoint:
                report["checkpoint_saved"] = bool(checkpoint)
            if checkpoint:
                previous = checkpoint
        except (
            OSError,
            sqlite3.Error,
            TypeError,
            ValueError,
            KeyError,
            IndexError,
            RecursionError,
            OverflowError,
        ):
            report = dict(status="unavailable", healthy=False)
        report["checked_at"] = datetime.now(timezone.utc).isoformat()
        print(json.dumps(report), flush=True)
        if not args.daily:
            return 0 if report["healthy"] else 1
        time.sleep(86400)
