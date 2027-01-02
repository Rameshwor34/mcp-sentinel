"""Read-only local archive inspection. Never initialize a live ledger."""

from collections import Counter, defaultdict
from contextlib import contextmanager, closing
from datetime import datetime, timezone
import json
import shutil
import sqlite3
import tempfile
from pathlib import Path


@contextmanager
def reader(path):
    uri = path.resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("pragma trusted_schema=off")
        db.execute("pragma query_only=on")
        db.execute("begin")
        yield db


def schema(db):
    return {
        name: [
            dict(col)
            for col in db.execute("select * from pragma_table_info(?)", (name,))
        ]
        for (name,) in db.execute(
            "select name from sqlite_schema where type='table' order by name"
        )
    }


def storage(path, baseline=None, rehearsal=False, minimum_free=0):
    if minimum_free < 0:
        raise ValueError("negative headroom")
    with reader(path) as db:
        tables = schema(db)
        free = shutil.disk_usage(path.parent).free
        indexes = []
        for table in tables:
            for row in db.execute("select * from pragma_index_list(?)", (table,)):
                cols = [
                    c["name"]
                    for c in db.execute(
                        "select * from pragma_index_info(?)", (row["name"],)
                    )
                ]
                indexes.append(
                    dict(
                        table=table,
                        name=row["name"],
                        columns=cols,
                        unique=bool(row["unique"]),
                    )
                )
        result = dict(
            tables=tables,
            indexes=indexes,
            free_bytes=free,
            low_space=free < minimum_free,
            database_bytes=db.execute("pragma page_count").fetchone()[0]
            * db.execute("pragma page_size").fetchone()[0],
            integrity=[row[0] for row in db.execute("pragma integrity_check")],
            foreign_key_errors=[
                dict(row) for row in db.execute("pragma foreign_key_check")
            ],
        )
        try:
            result["object_bytes"] = dict(
                db.execute("select name,sum(pgsize) from dbstat group by name")
            )
        except sqlite3.OperationalError:
            result["object_bytes"] = None
        if baseline:
            with reader(baseline) as prior:
                old = schema(prior)
            result["schema_delta"] = dict(
                added=sorted(tables.keys() - old.keys()),
                removed=sorted(old.keys() - tables.keys()),
                changed=sorted(
                    k for k in tables.keys() & old.keys() if tables[k] != old[k]
                ),
            )
        if rehearsal:
            with tempfile.TemporaryDirectory() as folder:
                copy = Path(folder) / "rehearsal.sqlite"
                with closing(sqlite3.connect(copy)) as dest:
                    db.backup(dest)
                with reader(copy) as restored:
                    result["rehearsal"] = dict(
                        schema_matches=schema(restored) == tables,
                        integrity=[
                            r[0] for r in restored.execute("pragma integrity_check")
                        ],
                    )
        return result


def timestamp(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("timestamps require explicit UTC offset")
    return stamp.astimezone(timezone.utc)


def investigate(path, trace=None, anchor=None, neighbors=None, gap=60, case=None):
    if gap < 0 or (neighbors is not None and (neighbors < 0 or not anchor)):
        raise ValueError("invalid timeline settings")
    case = case or {}
    filters = dict(case.get("filters", {}))
    if trace:
        filters["trace_id"] = trace
    if filters.keys() - {
        "trace_id",
        "agent_id",
        "server_id",
        "tool_name",
        "decision",
        "rule_id",
        "method",
    }:
        raise ValueError("unsupported filter")
    query = (
        "select seq,event_id,trace_id,ts,agent_id,server_id,tool_name,method,decision,"
        "rule_id,redacted_count,gateway_latency_ms from security_events"
    )
    if filters:
        query += " where " + " and ".join(f"{field}=?" for field in filters)
    query += " order by seq"
    with reader(path) as db:
        params = list(filters.values())
        plan = [r["detail"] for r in db.execute("explain query plan " + query, params)]
        rows = [dict(r) for r in db.execute(query, params)]
    dates = [timestamp(r["ts"]) for r in rows]
    anchor_time = timestamp(anchor) if anchor else None
    if anchor_time and dates:
        center = min(range(len(dates)), key=lambda i: abs(dates[i] - anchor_time))
    else:
        center = 0
    nearest = rows[center]["seq"] if rows else None
    if neighbors is not None:
        window = slice(max(0, center - neighbors), center + neighbors + 1)
        rows, dates = rows[window], dates[window]
    gaps, regressions = [], []
    traces = defaultdict(list)
    monthly = Counter()
    bookmarks = set(case.get("bookmarks", []))
    for i, (row, dt) in enumerate(zip(rows, dates)):
        row["offset_seconds"] = (dt - (anchor_time or dates[0])).total_seconds()
        row["bookmarked"] = row["event_id"] in bookmarks
        traces[row["trace_id"]].append(row["seq"])
        monthly[dt.strftime("%Y-%m")] += len(json.dumps(row).encode("utf8")) + 1
        if i:
            seconds = (dt - dates[i - 1]).total_seconds()
            if seconds < 0 or seconds > gap:
                (regressions if seconds < 0 else gaps).append(
                    dict(start=rows[i - 1]["seq"], end=row["seq"], seconds=seconds)
                )
    return dict(
        rows=rows,
        nearest=nearest,
        query_plan=plan,
        gaps=gaps,
        regressions=regressions,
        methods=Counter(r["method"] for r in rows),
        decisions=Counter(r["decision"] for r in rows),
        traces=traces,
        monthly_jsonl_bytes=monthly,
        handoff=dict(
            events=[{"seq": r["seq"], "event_id": r["event_id"]} for r in rows],
            questions=case.get("questions", []),
        ),
    )


def case_folder(report, folder):
    """Create a new self-contained metadata case and editable investigator sidecar."""
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    rows = report["rows"]
    summary = {
        "range": [rows[0]["seq"], rows[-1]["seq"]] if rows else [],
        "traces": report["traces"],
        "events": report["handoff"]["events"],
    }
    (folder / "evidence.json").write_text(
        json.dumps(summary, indent=2), encoding="utf8"
    )
    (folder / "case.json").write_text(
        json.dumps(
            dict(
                filters={},
                notes="",
                questions=report["handoff"]["questions"],
                bookmarks=[r["event_id"] for r in rows if r.get("bookmarked")],
            ),
            indent=2,
        ),
        encoding="utf8",
    )
    payload = json.dumps(rows).replace("<", "\\u003c")
    page = (
        """<!doctype html><html lang="en"><meta charset="utf-8"><title>Audit case</title>
    <style>body{font:16px system-ui;margin:2rem;color:#122a3e}button,select{font:inherit;padding:.4rem;margin:.3rem}td,th{padding:.6rem;border-bottom:1px solid #ccd;text-align:left}button{cursor:pointer}</style>
    <h1>Case timeline</h1><div id="chips"></div><p id="summary" role="status"></p>
    <table><thead><tr id="head"></tr></thead><tbody id="list"></tbody></table>
    <script type="application/json" id="events">"""
        + payload
        + """</script>
    <script>
    const by=id=>document.getElementById(id), rows=JSON.parse(by("events").textContent);
    const keys=["seq","ts","trace_id","agent_id","server_id","tool_name","decision","rule_id"];
    const filters=new Map();
    function node(parent,kind,text){const n=document.createElement(kind);n.textContent=text;parent.append(n);return n}
    for(const k of keys)node(by("head"),"th",k);
    function paint(){
      by("list").replaceChildren();by("chips").replaceChildren();
      for(const [k,v] of filters){
        const b=node(by("chips"),"button",k+" = "+v+" [remove]");b.onclick=()=>{filters.delete(k);paint()}
      }
      const selected=rows.filter(row=>[...filters].every(([k,v])=>row[k]===v));
      by("summary").textContent=selected.length+" events. Select a value to filter, or a chip to clear it.";
      for(const row of selected){
        const tr=by("list").insertRow();
        for(const k of keys){
          const td=tr.insertCell();
          if(k==="seq"||k==="ts")td.textContent=row[k];
          else node(td,"button",row[k]).onclick=()=>{filters.set(k,row[k]);paint()}
        }
      }
    }
    paint()</script></html>"""
    )
    (folder / "timeline.html").write_text(page, encoding="utf8")
    return summary
