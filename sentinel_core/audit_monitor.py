"""Read-only audit monitoring with process-local continuity checks."""

import json
import shutil
import sqlite3
import time
from datetime import datetime, timezone

from .archive_review import reader
from .audit import AuditLedger


def inspect(path, previous=None, minimum_free=0):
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
        elif not total:
            status = "empty"
        else:
            checkpoint = (
                total,
                db.execute(
                    "SELECT event_hash FROM security_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()[0],
            )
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
    previous = None
    while True:
        try:
            report, checkpoint = inspect(args.source, previous, args.minimum_free)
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
