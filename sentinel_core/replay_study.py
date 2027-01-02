"""Reproducible, resumable comparisons over local audit exports."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import random
import tempfile

from .archive_review import timestamp
from .policy import PolicyConfig, PolicyEngine

DECISIONS = ("ALLOW", "DENY", "REQUIRE_HITL")


def example():
    return dict(
        candidates={
            "standard": {},
            "strict": {"default_allow_tools": False, "allowed_tools": ["lookup"]},
        },
        seed=10,
        weights={"write_file": 2},
        max_new_denials=0,
        synthetic=[
            dict(
                event_id="example-" + str(i),
                tool_name=tool,
                server_id="local",
                ts=f"2026-01-0{i + 1}T00:00:00Z",
                decision="ALLOW",
                method="tools/call",
                args_redacted={},
                pinned_match=True,
                session_taint=[],
            )
            for i, tool in enumerate(("lookup", "write_file"))
        ],
    )


def policy(data):
    settings = dict(data)
    for key in ("allowed_tools", "denied_tools"):
        if key in settings:
            if not isinstance(settings[key], list) or not all(
                isinstance(v, str) for v in settings[key]
            ):
                raise ValueError("expected tool lists")
            settings[key] = set(settings[key])
    cfg = PolicyConfig(**settings)
    for key, value in vars(cfg).items():
        if key == "max_order_usd":
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ValueError("invalid cap")
        elif type(value) not in (bool, set):
            raise ValueError("incorrect switch type")
    return PolicyEngine(cfg)


def select(rows, settings):
    reasons = Counter()
    selected = []
    ids = set()
    start = timestamp(settings["from"]) if "from" in settings else None
    end = timestamp(settings["until"]) if "until" in settings else None
    for synthetic, batch in ((False, rows), (True, settings.get("synthetic", []))):
        for event in batch:
            if event.get("method") != "tools/call":
                reasons["not a tool call"] += 1
                continue
            required = (
                "tool_name",
                "server_id",
                "event_id",
                "ts",
                "args_redacted",
                "session_taint",
                "pinned_match",
                "decision",
            )
            if any(k not in event for k in required):
                reasons["missing inputs"] += 1
                continue
            if (
                not isinstance(event["args_redacted"], dict)
                or event["decision"] not in DECISIONS
                or type(event["pinned_match"]) is not bool
                or not isinstance(event["session_taint"], list)
            ):
                raise ValueError("invalid observation")
            key = event["event_id"]
            if key in ids:
                raise ValueError("duplicate event identifier")
            ids.add(key)
            t = timestamp(event["ts"])
            if (start and t < start) or (end and t >= end):
                reasons["time filter"] += 1
                continue
            if settings.get("tools") and event["tool_name"] not in settings["tools"]:
                reasons["tool filter"] += 1
                continue
            excluded = settings.get("exclude", {})
            if key in excluded:
                if not excluded[key].strip():
                    raise ValueError("exclusion needs a reason")
                reasons["excluded: " + excluded[key]] += 1
                continue
            selected.append((t, synthetic, event))
    size = settings.get("sample", len(selected))
    if size < len(selected):
        groups = defaultdict(list)
        for i, (_, _, ev) in enumerate(selected):
            groups[ev["decision"]].append(i)
        if type(size) is not int or size < len(groups):
            raise ValueError("sample must fit each observed outcome")
        rng = random.Random(settings.get("seed", 0))
        indices = {rng.choice(group) for group in groups.values()}
        indices.update(
            rng.sample(sorted(set(range(len(selected))) - indices), size - len(indices))
        )
        reasons["sampling"] = len(selected) - size
        selected = [selected[i] for i in sorted(indices)]
    return sorted(selected, key=lambda item: (item[0], item[2]["event_id"])), reasons


def calculate(engine, observation, settings):
    when, synthetic, event = observation
    tool = event["tool_name"]
    weight = settings.get("weights", {}).get(tool, 1)
    if not math.isfinite(weight) or weight < 0:
        raise ValueError("invalid weight")
    result = engine.evaluate_tool_call(
        server_id=event["server_id"],
        tool_name=tool,
        args=event["args_redacted"],
        pinned_match=event["pinned_match"],
        session_tainted=bool(event["session_taint"]),
        taint_sources=event["session_taint"],
    )
    return dict(
        id=event["event_id"],
        time=when.isoformat(),
        tool=tool,
        old=event["decision"],
        new=result.decision.value,
        rule=result.rule_id,
        original_rule=event.get("rule_id"),
        synthetic=synthetic,
        weight=weight,
    )


def summarize(rows, settings):
    grid = {a: {b: 0 for b in DECISIONS} for a in DECISIONS}
    changes, calendar, rules = [], Counter(), Counter()
    slices = defaultdict(Counter)
    hours = settings.get("slice_hours", 24)
    if type(hours) is not int or hours <= 0:
        raise ValueError("invalid interval")
    for item in rows:
        a, b = item["old"], item["new"]
        grid[a][b] += 1
        seconds = hours * 3600
        epoch = int(timestamp(item["time"]).timestamp() // seconds) * seconds
        period = datetime.fromtimestamp(epoch, timezone.utc).isoformat()
        slices[period]["total"] += 1
        if a != b:
            changes.append(item)
            calendar[item["time"][:10]] += 1
            rules[item["rule"]] += 1
            slices[period]["changed"] += 1
    review = sum(grid[d]["REQUIRE_HITL"] for d in ("ALLOW", "DENY"))
    eliminated = sum(grid["REQUIRE_HITL"][d] for d in ("ALLOW", "DENY"))
    return dict(
        grid=grid,
        first=changes[0] if changes else None,
        changed=len(changes),
        calendar=calendar,
        rules=rules.most_common(),
        weighted=sum(r["weight"] for r in changes),
        additional_reviews=review,
        net_reviews=review - eliminated,
        intervals=slices,
        within_budget=grid["ALLOW"]["DENY"]
        <= settings.get("max_new_denials", len(rows)),
        narratives=[
            f"{r['tool']} changed from {r['old']} to {r['new']} under {r['rule']}."
            for r in changes[:5]
        ],
        outcomes={r["id"]: r["new"] for r in rows},
        details=rows,
    )


def study(rows, settings, checkpoint=None, golden=None):
    interval = settings.get("checkpoint_every", 100)
    if type(interval) is not int or interval < 1:
        raise ValueError("invalid checkpoint interval")
    selected, reasons = select(rows, settings)
    if not selected:
        raise ValueError("empty cohort")
    engines = {k: policy(v) for k, v in settings["candidates"].items()}
    if not engines:
        raise ValueError("missing candidates")
    fingerprint = hashlib.sha256(
        json.dumps([rows, settings], sort_keys=True, allow_nan=False).encode()
    ).hexdigest()
    progress = {name: [] for name in engines}
    resumed = 0
    if checkpoint and checkpoint.exists():
        saved = json.loads(checkpoint.read_text(encoding="utf8"))
        if saved["fingerprint"] != fingerprint:
            raise ValueError("checkpoint inputs changed")
        progress = saved["progress"]
        if progress.keys() != engines.keys():
            raise ValueError("checkpoint candidate mismatch")
        resumed = len(next(iter(progress.values())))
        expected = [ev["event_id"] for _, _, ev in selected[:resumed]]
        if any(
            [item["id"] for item in items] != expected for items in progress.values()
        ):
            raise ValueError("checkpoint offset mismatch")
    for i in range(resumed, len(selected)):
        for name, engine in engines.items():
            progress[name].append(calculate(engine, selected[i], settings))
        if checkpoint and ((i + 1) % interval == 0 or i + 1 == len(selected)):
            fd, tmp = tempfile.mkstemp(dir=checkpoint.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf8") as stream:
                    json.dump(dict(fingerprint=fingerprint, progress=progress), stream)
                os.replace(tmp, checkpoint)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
    reports = {name: summarize(items, settings) for name, items in progress.items()}
    expected = {name: result["outcomes"] for name, result in reports.items()}
    return dict(
        fingerprint=fingerprint,
        from_time=selected[0][0].isoformat(),
        until_time=selected[-1][0].isoformat(),
        selected=len(selected),
        excluded=reasons,
        resumed=resumed,
        results=reports,
        settings={k: v for k, v in settings.items() if k != "synthetic"},
        ranking=sorted(
            reports,
            key=lambda k: (not reports[k]["within_budget"], reports[k]["weighted"], k),
        ),
        passed=all(r["within_budget"] for r in reports.values())
        and (golden is None or golden == expected),
        matches_golden=golden == expected if golden is not None else None,
        expected=expected,
    )
