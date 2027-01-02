"""Local incident records, separate exercise namespace and chronological handoffs."""

from collections import Counter
from contextlib import closing
from datetime import date
import html
import json
from pathlib import Path
import sqlite3
import uuid

from .archive_review import timestamp
from .models import utc_now_iso

STEPS = ("draft", "investigating", "contained", "recovered", "closed")
SPEC = Path(__file__).resolve().parent / "spec"
RUNBOOK = (
    (SPEC if SPEC.is_dir() else SPEC.parent.parent / "docs")
    / "enterprise"
    / "ENTERPRISE_DR_RUNBOOK.md"
)


def required(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("non-empty text required")
    return value.strip()


def draft(change, rows, now):
    requested = set(change.get("events", []))
    selected = [r for r in rows if r["event_id"] in requested]
    if not requested or len(selected) != len(requested):
        raise ValueError("select existing event IDs")
    assets = sorted({r[k] for r in selected for k in ("server_id", "tool_name")})
    traces = sorted({r["trace_id"] for r in selected})
    high = any(r["decision"] == "DENY" for r in selected)
    severity = (
        "critical"
        if change.get("confirmed_loss") is True
        else (
            "high"
            if high or len(traces) >= 3
            else "medium"
            if len(assets) > 2
            else "low"
        )
    )
    return dict(
        id=uuid.uuid4().hex[:12],
        title=required(change["title"]),
        status="draft",
        owner=required(change["owner"]),
        events=sorted(requested),
        assets=assets,
        traces=traces,
        severity=severity,
        created=now,
        first_event=min((r["ts"] for r in selected), key=timestamp),
        history=[],
        tasks={},
        factors=[],
        duplicates=[],
        milestones={"draft": now},
        version=0,
    )


def blockers(record):
    issues = [k for k, v in record["tasks"].items() if not v["done"]]
    for kind in ("containment", "recovery"):
        if not any(v["kind"] == kind for v in record["tasks"].values()):
            issues.append("Missing " + kind + " criteria")
    return issues


def edit(case, change, cases, now):
    action = change["action"]
    if case["status"] == "closed":
        raise ValueError("archived record")
    if action == "create":
        detail = case["title"]
    elif action in ("title", "owner", "note", "factor"):
        detail = required(change["text"])
        if action == "factor":
            if detail not in case["factors"]:
                case["factors"].append(detail)
        elif action != "note":
            case[action] = detail
    elif action == "link":
        detail = change["other"]
        if detail == case["id"] or detail not in cases or detail in case["duplicates"]:
            raise ValueError("invalid duplicate")
        case["duplicates"].append(detail)
    elif action == "task":
        detail = required(change["text"])
        kind = change["kind"]
        if detail in case["tasks"] or kind not in (
            "containment",
            "recovery",
            "followup",
        ):
            raise ValueError("invalid task")
        due = (
            date.fromisoformat(change["due"]).isoformat() if change.get("due") else None
        )
        if kind == "followup" and due is None:
            raise ValueError("followup requires due date")
        case["tasks"][detail] = dict(kind=kind, done=False, due=due)
    elif action == "complete":
        detail = change["text"]
        case["tasks"][detail]["done"] = True
    elif action == "advance":
        detail = STEPS[STEPS.index(case["status"]) + 1]
        if change["to"] != detail:
            raise ValueError("invalid state transition")
        for state, kind in (("contained", "containment"), ("recovered", "recovery")):
            if detail == state:
                selected = [t for t in case["tasks"].values() if t["kind"] == kind]
                if not selected or not all(t["done"] for t in selected):
                    raise ValueError("incomplete criteria")
        if detail == "closed" and blockers(case):
            raise ValueError("unresolved tasks")
        case["status"] = detail
        case["milestones"][detail] = now
    else:
        raise ValueError("unknown action")
    case["version"] += 1
    case["history"].append(
        dict(time=now, actor=required(change["actor"]), action=action, detail=detail)
    )


def board(
    path,
    *,
    exercise=False,
    change=None,
    rows=(),
    since=None,
    search="",
    archived=False,
    now=None,
):
    now = now or utc_now_iso()
    cutoff = timestamp(since) if since else None
    scope = "exercise" if exercise else "live"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS sentinel_cases(scope TEXT,id TEXT,record TEXT,PRIMARY KEY(scope,id))"
        )
        db.execute("BEGIN IMMEDIATE" if change else "BEGIN")
        cases = {
            key: json.loads(record)
            for key, record in db.execute(
                "SELECT id,record FROM sentinel_cases WHERE scope=? ORDER BY rowid",
                (scope,),
            )
        }
        changed = None
        if change:
            if change["action"] == "create":
                case = draft(change, rows, now)
                if case["id"] in cases:
                    raise ValueError("identifier conflict")
            else:
                case = cases[change["id"]]
                if case["version"] != change["version"]:
                    raise ValueError("stale version")
            edit(case, change, cases, now)
            changed = case["id"]
            cases[changed] = case
            db.execute(
                "INSERT OR REPLACE INTO sentinel_cases VALUES(?,?,?)",
                (scope, changed, json.dumps(case)),
            )
    factors = Counter()
    handoff, selected, followups = [], [], []
    prior = []
    for item in cases.values():
        factors.update(item["factors"])
        item["related"] = [
            p["id"] for p in prior if set(p["assets"]) & set(item["assets"])
        ]
        prior.append(item)
        item["blockers"] = blockers(item)
        m = item["milestones"]
        item["elapsed_seconds"] = (
            timestamp(m.get("closed", now)) - timestamp(item["created"])
        ).total_seconds()
        item["intervals"] = {
            "detection": (
                timestamp(item["created"]) - timestamp(item["first_event"])
            ).total_seconds()
        }
        for a, b in zip(STEPS, STEPS[1:]):
            if b in m:
                item["intervals"][b] = (
                    timestamp(m[b]) - timestamp(m[a])
                ).total_seconds()
        for action in item["history"]:
            if cutoff is None or timestamp(action["time"]) > cutoff:
                handoff.append(dict(action, id=item["id"]))
        for task, info in item["tasks"].items():
            if info["kind"] == "followup" and not info["done"]:
                followups.append(dict(id=item["id"], task=task, due=info["due"]))
        if (not archived or item["status"] == "closed") and any(
            search.casefold() in x.casefold()
            for x in [item["title"], item["id"], *item["assets"]]
        ):
            selected.append(item)
    return dict(
        scope=scope,
        changed=changed,
        cases=selected,
        as_of=now,
        handoff=sorted(handoff, key=lambda r: r["time"]),
        followups=sorted(followups, key=lambda r: r["due"]),
        recurrence=[
            dict(factor=k, count=n, bar="#" * min(40, n))
            for k, n in factors.most_common()
        ],
        runbook=RUNBOOK.as_uri()
        if RUNBOOK.exists()
        else "docs/enterprise/ENTERPRISE_DR_RUNBOOK.md",
    )


def markdown(board, key):
    case = next((r for r in board["cases"] if r["id"] == key), None)
    if not case:
        raise ValueError("case not found")

    def safe(s):
        return (
            html.escape(str(s))
            .replace("\n", " ")
            .replace("\r", " ")
            .replace("[", r"\[")
            .replace("!", r"\!")
        )

    lines = [
        "# " + safe(case["title"]),
        "",
        f"{board['scope']} / {case['status']} / {case['severity']}",
        "",
        "Owner  " + safe(case["owner"]),
        "",
        "## Affected assets",
    ]
    lines.extend("- " + safe(a) for a in case["assets"])
    lines.extend(
        [
            "",
            "## Contributing factors",
            *["- " + safe(f) for f in case["factors"]],
            "",
            "## Timeline",
        ]
    )
    lines.extend(
        f"- {h['time']}  {safe(h['actor'])}  {h['action']}  {safe(h['detail'])}"
        for h in case["history"]
    )
    lines.extend(["", "## Checklist"])
    for task, info in case["tasks"].items():
        lines.append(
            "- ["
            + ("x" if info["done"] else " ")
            + "] "
            + safe(task)
            + " "
            + (info["due"] or "")
        )
    lines.extend(["", f"[Recovery runbook]({board['runbook']})", ""])
    return "\n".join(lines)
