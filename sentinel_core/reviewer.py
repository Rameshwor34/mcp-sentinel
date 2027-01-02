"""Local review workflow over the existing HITL approval queue."""

from collections import Counter, defaultdict
from datetime import timedelta
import hashlib
import json

from .archive_review import timestamp
from .export_mask import clean
from .governance import ApprovalQueue
from .models import utc_now_iso

PRESETS = {
    "scope": "Outside requested scope",
    "context": "More context needed",
    "duplicate": "Duplicate request",
    "policy": "Policy requirements not met",
}


def required(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("nonempty text required")
    return value.strip()


def training(path):
    with path.open("xb"):
        pass
    q = ApprovalQueue(path)
    for amount in (10, 10, 45):
        q.create_request(
            "fictional", "transfer", "demo", "Synthetic transfer", {"amount": amount}
        )
    return board(q)


def state_for(row, policy, now):
    tool = policy.get("tools", {}).get(row["tool_name"], {})
    ttl = tool.get("ttl_seconds")
    deadline = (
        (timestamp(row["requested_at"]) + timedelta(seconds=ttl)).isoformat()
        if ttl is not None
        else None
    )
    check = tool.get("checklist", [])
    if not isinstance(check, list) or not all(isinstance(x, str) and x for x in check):
        raise ValueError("invalid checklist")
    return dict(
        owner=None,
        claimed=None,
        policy=policy.get("version"),
        checklist=check,
        priority=int(tool.get("priority", 0)),
        deadline=deadline,
        phase="waiting",
        draft=None,
        history=[],
        paused_until=None,
        version=0,
    )


def update(row, state, change, policy, now):
    if row["status"] != "PENDING" or state["version"] != change["version"]:
        raise ValueError("closed or stale request")
    actor = required(change["actor"])
    action = change["action"]
    note = change.get("note", "")
    if "preset" in change:
        note = PRESETS[change["preset"]]
    if action == "claim":
        if state["owner"]:
            raise ValueError("already claimed")
        fresh = state_for(row, policy, now)
        state.update(fresh, owner=actor, claimed=now, phase="active")
    elif state["owner"] != actor:
        raise ValueError("claim request first")
    elif action == "handoff":
        required(note)
        state.update(owner=required(change["to"]), draft=None)
    elif action == "refresh":
        if state["policy"] is not None and policy.get("version") is None:
            raise ValueError("supply versioned review policy")
        fresh = state_for(row, policy, now)
        for key in ("policy", "checklist", "priority", "deadline"):
            state[key] = fresh[key]
        state.update(draft=None, phase="active", paused_until=None)
    elif action == "clarify":
        required(note)
        state.update(phase="clarification", draft=None)
    elif action == "pause":
        if timestamp(change["until"]) <= timestamp(now):
            raise ValueError("pause must end in future")
        state.update(phase="paused", paused_until=change["until"], draft=None)
    elif action == "resume":
        if (
            state["paused_until"]
            and timestamp(state["paused_until"]) > timestamp(now)
            and not note
        ):
            raise ValueError("early resume requires a reason")
        state.update(phase="active", paused_until=None)
    elif action == "draft":
        if change["decision"] not in ("APPROVED", "DENIED"):
            raise ValueError("invalid decision")
        state["draft"] = {"decision": change["decision"], "reason": required(note)}
    elif action == "undo":
        state["draft"] = None
    elif action == "submit":
        draft = state["draft"]
        if not draft or state["phase"] != "active":
            raise ValueError("active draft required")
        if draft["decision"] == "APPROVED":
            if state["deadline"] and timestamp(now) >= timestamp(state["deadline"]):
                raise ValueError("expired")
            fresh = state_for(row, policy, now)
            if any(
                fresh[k] != state[k]
                for k in ("policy", "checklist", "priority", "deadline")
            ):
                raise ValueError("stale policy")
            if set(change.get("checked", [])) != set(state["checklist"]):
                raise ValueError("incomplete checklist")
        row.update(status=draft["decision"], decided_by=actor, decided_at=now)
        state["phase"] = "complete"
    else:
        raise ValueError("unknown action")
    state["version"] += 1
    state["history"].append(dict(action=action, actor=actor, at=now, note=note))


def review_durations(state, end):
    """Track paused and clarification time separately from active review."""
    start = None
    paused = 0
    for record in state["history"]:
        action = record["action"]
        at = timestamp(record["at"])
        if action in ("pause", "clarify") and start is None:
            start = at
        elif action in ("resume", "refresh", "submit") and start is not None:
            paused += max(0, (at - start).total_seconds())
            start = None
    if start is not None:
        paused += max(0, (end - start).total_seconds())
    return paused


def board(queue, policy=None, change=None, one=False, now=None):
    now = now or utc_now_iso()
    policy = policy or {}
    moment = timestamp(now)
    with queue._connect() as db:
        db.execute("BEGIN IMMEDIATE" if change else "BEGIN")
        rows = [
            dict(r)
            for r in db.execute("SELECT * FROM approvals ORDER BY requested_at,rowid")
        ]
        states = {
            r[0]: json.loads(r[1])
            for r in db.execute("SELECT approval_id,metadata FROM approval_reviews")
        }
        if change:
            key = change["id"]
            row = next((r for r in rows if r["approval_id"] == key), None)
            if not row:
                raise ValueError("unknown request")
            state = states.setdefault(key, state_for(row, policy, now))
            update(row, state, change, policy, now)
            db.execute(
                "INSERT OR REPLACE INTO approval_reviews VALUES(?,?)",
                (key, json.dumps(state)),
            )
            if change["action"] == "submit":
                db.execute(
                    "UPDATE approvals SET status=?,decided_by=?,decided_at=? WHERE approval_id=?",
                    (row["status"], row["decided_by"], now, key),
                )
    items, abandoned, receipts = [], [], []
    workload = Counter()
    previous = {}
    groups = defaultdict(list)
    outcomes = defaultdict(set)
    for row in rows:
        key = row["approval_id"]
        state = states.get(key) or state_for(row, policy, now)
        request = timestamp(row["requested_at"])
        claimed = timestamp(state["claimed"]) if state["claimed"] else None
        end = timestamp(row["decided_at"]) if row["decided_at"] else moment
        tool = (row["agent_id"], row["server_id"], row["tool_name"])
        args = json.loads(row["args_redacted_json"])
        group = hashlib.sha256(
            json.dumps([tool, args], sort_keys=True).encode()
        ).hexdigest()
        groups[group].append(key)
        prior = previous.get(tool)
        diff = (
            []
            if prior is None
            else sorted(
                k
                for k in args.keys() | prior.keys()
                if k not in prior or k not in args or args[k] != prior[k]
            )
        )
        previous[tool] = args
        wait = ((claimed or end) - request).total_seconds()
        review = (end - claimed).total_seconds() if claimed else None
        paused = review_durations(state, end)
        active = max(0, review - paused) if review is not None else None
        if row["status"] != "PENDING":
            outcomes[group].add(row["status"])
            receipts.append(
                dict(
                    id=key,
                    status=row["status"],
                    decided_at=row["decided_at"],
                    wait_seconds=wait,
                    review_seconds=review,
                    paused_seconds=paused,
                    active_seconds=active,
                )
            )
            continue
        if claimed:
            workload[state["owner"]] += 1
            if (
                moment - timestamp(state["history"][-1]["at"])
            ).total_seconds() > policy.get("abandoned_seconds", 3600):
                abandoned.append(key)
        countdown = (
            (timestamp(state["deadline"]) - moment).total_seconds()
            if state["deadline"]
            else None
        )
        fresh = state_for(row, policy, now)
        stale = any(
            state[k] != fresh[k]
            for k in ("policy", "checklist", "deadline", "priority")
        )
        items.append(
            dict(
                state,
                id=key,
                tool=tool[2],
                agent=tool[0],
                server=tool[1],
                reason=row["reason"],
                changed_fields=diff,
                remaining_seconds=countdown,
                stale=stale,
                wait_seconds=wait,
                review_seconds=review,
                paused_seconds=paused,
                active_seconds=active,
                requested_at=row["requested_at"],
            )
        )
    items.sort(
        key=lambda i: (
            i["phase"] in ("paused", "clarification"),
            -i["priority"],
            i["requested_at"],
        )
    )
    return clean(
        dict(
            items=items[:1] if one else items,
            pending=len(items),
            presets=PRESETS,
            workload=[
                dict(owner=k, count=n, bar="#" * min(n, 40))
                for k, n in workload.most_common()
            ],
            abandoned=abandoned,
            receipts=receipts,
            duplicates=[v for v in groups.values() if len(v) > 1],
            inconsistent=[groups[k] for k, v in outcomes.items() if len(v) > 1],
        )
    )[0]
