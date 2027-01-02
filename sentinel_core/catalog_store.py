"""Staged catalog review with atomic updates to Sentinel's native tool pins."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile

from .catalog_review import delta, index, walk
from .models import utc_now_iso
from .pinning import ManifestPinStore, compute_manifest_hash


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(obj):
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


def compare(left, right):
    change = delta(left, right)
    old, new = index(left), index(right)
    for name, info in change["changed"].items():
        for key in ("annotations", "outputSchema"):
            if key in info["changed_keys"]:
                info[key] = {"before": old[name].get(key), "after": new[name].get(key)}
    for section, key in (("resources", "uri"), ("prompts", "name")):
        a, b = ({r[key]: r for r in item.get(section, [])} for item in (left, right))
        change[section] = dict(
            added=sorted(b.keys() - a.keys()),
            removed=sorted(a.keys() - b.keys()),
            changed={
                k: dict(before=a[k], after=b[k])
                for k in sorted(a.keys() & b.keys())
                if a[k] != b[k]
            },
        )
    return change


def review(
    path,
    server,
    *,
    candidate=None,
    accept=None,
    author=None,
    comment=None,
    tool=None,
    field=None,
    rehearse=False,
):
    if not server or (candidate is not None and accept is not None):
        raise ValueError("stage or accept separately")
    store = ManifestPinStore(path)
    with store._connect() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS catalog_pending(
           server TEXT PRIMARY KEY, token TEXT, snapshot TEXT, staged_at TEXT)""")
        db.execute("""CREATE TABLE IF NOT EXISTS catalog_history(
           version INTEGER PRIMARY KEY, server TEXT, snapshot TEXT, author TEXT, comment TEXT, approved_at TEXT)""")
        records = list(
            db.execute(
                "SELECT * FROM catalog_history WHERE server=? ORDER BY version",
                (server,),
            )
        )
        current = json.loads(records[-1]["snapshot"]) if records else {"tools": []}
        pins = [
            dict(row)
            for row in db.execute(
                "SELECT * FROM tool_pins WHERE server_id=? ORDER BY tool_name",
                (server,),
            )
        ]
        if not records and pins:
            current = {
                "tools": [
                    dict(
                        name=p["tool_name"],
                        description=p["description"],
                        inputSchema=json.loads(p["schema_json"]),
                    )
                    for p in pins
                ]
            }

        def token(snapshot):
            return digest(
                [server, snapshot, pins, records[-1]["version"] if records else None]
            )

        if candidate is not None:
            candidate = candidate.get("result", candidate)
            for name, entry in index(candidate).items():
                if (
                    not name
                    or not isinstance(entry.get("inputSchema", {}), dict)
                    or not isinstance(entry.get("description", ""), str)
                ):
                    raise ValueError("invalid tool manifest")
            for section, key in (("prompts", "name"), ("resources", "uri")):
                entries = candidate.get(section, [])
                if len({e[key] for e in entries}) != len(entries):
                    raise ValueError("duplicate catalog key")
            db.execute(
                "INSERT OR REPLACE INTO catalog_pending VALUES(?,?,?,?)",
                (server, token(candidate), canonical(candidate), utc_now_iso()),
            )
        pending = db.execute(
            "SELECT * FROM catalog_pending WHERE server=?", (server,)
        ).fetchone()
        if accept is not None:
            if not pending or not (
                author and author.strip() and comment and comment.strip()
            ):
                raise ValueError("pending catalog, reviewer and rationale required")
            selected = json.loads(pending["snapshot"])
            if accept != pending["token"] or accept != token(selected):
                raise ValueError("stale review")
            now = utc_now_iso()
            for name, entry in index(selected).items():
                description, schema = (
                    entry.get("description", ""),
                    entry.get("inputSchema", {}),
                )
                db.execute(
                    """INSERT OR REPLACE INTO tool_pins
                    (server_id,tool_name,pinned_sha256,description,schema_json,approved_by,approved_at,status)
                    VALUES(?,?,?,?,?,?,?,'PINNED')""",
                    (
                        server,
                        name,
                        compute_manifest_hash(server, name, description, schema),
                        description,
                        canonical(schema),
                        author,
                        now,
                    ),
                )
            db.execute(
                "INSERT INTO catalog_history(server,snapshot,author,comment,approved_at) VALUES(?,?,?,?,?)",
                (server, pending["snapshot"], author, comment, now),
            )
            db.execute("DELETE FROM catalog_pending WHERE server=?", (server,))
            current = selected
            pending = None
            records = list(
                db.execute(
                    "SELECT * FROM catalog_history WHERE server=? ORDER BY version",
                    (server,),
                )
            )
        result = dict(server=server, timeline=[], pending=None)
        for record in records:
            tools = index(json.loads(record["snapshot"]))
            entry = {
                k: record[k] for k in ("version", "author", "comment", "approved_at")
            }
            entry["pins"] = {
                k: digest(v) for k, v in tools.items() if not tool or k == tool
            }
            if tool and field is not None:
                nodes = {
                    p: v for p, v, _ in walk(tools.get(tool, {}).get("inputSchema", {}))
                }
                entry["field"] = nodes.get(field)
            result["timeline"].append(entry)
        if pending:
            proposed = json.loads(pending["snapshot"])
            result["pending"] = dict(
                token=pending["token"],
                staged_at=pending["staged_at"],
                stale=pending["token"] != token(proposed),
                diff=compare(current, proposed),
            )
    if rehearse:
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder) / "restore.db"
            with (
                closing(sqlite3.connect(path)) as source,
                closing(sqlite3.connect(copy)) as dest,
            ):
                source.backup(dest)
            restored = ManifestPinStore(copy)
            actual = {
                r["tool_name"]: r["pinned_sha256"]
                for r in restored.list_pins()
                if r["server_id"] == server
            }
            result["rehearsal"] = dict(
                count=len(actual),
                matches=all(
                    actual.get(name)
                    == compute_manifest_hash(
                        server, name, t.get("description", ""), t.get("inputSchema", {})
                    )
                    for name, t in index(current).items()
                ),
            )
    return result
