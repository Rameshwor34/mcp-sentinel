"""Offline, metadata-only analysis of time-ordered Sentinel events."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from statistics import median
import json
import math
import re
import time

from .metrics import format_prometheus_metrics, _percentile
from .archive_review import timestamp


def fixture():
    start = datetime(2026, 1, 5, tzinfo=timezone.utc)
    rows = []
    for i in range(96):
        rows.append(
            dict(
                event_id=f"evt-{i}",
                seq=i + 1,
                ts=(start + timedelta(hours=i + (i >= 48) * 170)).isoformat(),
                server_id="demo",
                tool_name="read" if i % 3 else "write",
                trace_id=f"trace-{i // 4}",
                agent_id="demo-01",
                args_bytes=i + 10,
                gateway_latency_ms=150 if i == 90 else 5 + i % 5,
                decision="DENY" if i in (20, 22, 90) else "ALLOW",
                error=i in (20, 22),
                counter=i % 48,
                role="files",
                redacted_count=int(i % 7 == 0),
            )
        )
    return {"rows": rows}


def stats(numbers):
    middle = median(numbers)
    return dict(
        count=len(numbers),
        median_ms=middle,
        mad_ms=median(abs(x - middle) for x in numbers),
        p95_ms=_percentile(numbers, 95),
        p99_ms=_percentile(numbers, 99),
    )


def chart(values):
    peak = max((x for x in values if x is not None), default=0) or 1
    return "".join(
        " " if x is None else ".:-=+*#%@"[min(8, int(8 * x / peak))] for x in values
    )


def report(data, config=None, prior=None, window=None, unit="ms", freeze=False):
    start = time.perf_counter_ns()
    config = config or {}
    offset = timezone(timedelta(minutes=config.get("utc_offset_minutes", 0)))
    exclusions = [(timestamp(a), timestamp(b)) for a, b in config.get("exclude", [])]
    budget = config.get("series_limit", 100)
    minimum = config.get("minimum", 5)
    threshold = config.get("threshold", 3)
    target = config.get("objective", {"latency_ms": 100, "success_pct": 99})
    limit = target["latency_ms"]
    pct = target["success_pct"]
    if not (
        0 <= pct <= 100
        and limit >= 0
        and minimum >= 1
        and threshold > 0
        and type(budget) is int
        and budget >= 1
    ):
        raise ValueError("invalid objective or threshold")
    if window is not None and window <= 0:
        raise ValueError("positive time window required")
    scale = {"ms": 1, "s": 0.001}[unit]
    rows = data["rows"] if isinstance(data, dict) else data
    times = sorted(
        ((timestamp(r["ts"]).astimezone(offset), r) for r in rows),
        key=lambda pair: pair[0],
    )
    if window and times:
        cutoff = times[-1][0] - timedelta(hours=window)
        times = [pair for pair in times if pair[0] > cutoff]
    total = len(times)
    times = [pair for pair in times if not any(a <= pair[0] < b for a, b in exclusions)]
    if not times:
        raise ValueError("no eligible observations")
    hourly = Counter()
    days = Counter()
    activity = Counter()
    sessions = defaultdict(list)
    latencies = defaultdict(list)
    samples = defaultdict(list)
    peers = defaultdict(set)
    labels = Counter()
    pairs = Counter()
    seen = {}
    streaks = Counter()
    longest = Counter()
    firsts, returns, resets, slow = [], [], [], []
    previous_count = None
    previous = prior["baseline"] if prior else {}
    missed = 0
    intervals = defaultdict(list)
    for when, row in times:
        tool = json.dumps([row["server_id"], row["tool_name"]], separators=(",", ":"))
        number = float(row["gateway_latency_ms"])
        if not math.isfinite(number) or number < 0:
            raise ValueError("invalid duration")
        reference = row["event_id"]
        if number > limit or row.get("error"):
            missed += 1
        if number > limit:
            slow.append(dict(event=reference, latency=number * scale))
        if "counter" in row:
            if previous_count is not None and row["counter"] < previous_count:
                resets.append(reference)
            previous_count = row["counter"]
        session = sessions[row["trace_id"]]
        if session:
            pairs[session[-1], tool] += 1
            if tool not in session:
                firsts.append(dict(event=reference, tool=tool))
        session.append(tool)
        if tool in seen:
            elapsed = (when - seen[tool]).total_seconds()
            if elapsed >= config.get("dormant_hours", 24) * 3600:
                returns.append(dict(event=reference, tool=tool, hours=elapsed / 3600))
        seen[tool] = when
        hourly[when.hour] += 1
        days[when.date()] += 1
        activity[when.replace(minute=0, second=0, microsecond=0)] += 1
        latencies[tool].append(number)
        samples[tool].append((reference, number, when.isoformat()))
        peers[
            config.get("roles", {}).get(row["tool_name"], row.get("role", "unknown"))
        ].add(tool)
        streaks[tool] = streaks[tool] + 1 if row.get("error") else 0
        longest[tool] = max(longest[tool], streaks[tool])
        day = intervals[when.date().isoformat()]
        if "args_bytes" in row:
            day.append(int(row["args_bytes"]))
        key = re.sub(r"\d+", "#", str(row.get("agent_id", "unknown")))[:64]
        if key not in labels and len(labels) >= budget - 1:
            key = "other"
        labels[key] += 1
    current = {k: stats(v) for k, v in latencies.items()}
    baseline = previous if freeze and prior else current
    profiles, alerts = {}, []
    ledger = list((prior or {}).get("feedback_ledger", []))
    feedback = {item["event"]: item["classification"] for item in ledger}
    for ident, classification in config.get("feedback", {}).items():
        if not isinstance(classification, str) or not classification.strip():
            raise ValueError("expected nonempty feedback")
        if feedback.get(ident) != classification:
            ledger.append(
                dict(
                    event=ident, classification=classification, revision=len(ledger) + 1
                )
            )
            feedback[ident] = classification
    trials = Counter()
    for tool, values in samples.items():
        ref = previous.get(tool, current[tool])
        ready = ref["count"] >= minimum
        deviation = max(ref["mad_ms"] * 1.4826, 0.001)
        profiles[tool] = dict(
            current[tool],
            needed=max(0, minimum - ref["count"]),
            confidence="established" if ready else "sparse",
            longest_error_run=longest[tool],
        )
        for ident, value, ts in values:
            z = (value - ref["median_ms"]) / deviation
            for bound in (threshold / 2, threshold, threshold * 2):
                trials[str(bound)] += int(ready and z > bound)
            if ready and z > threshold:
                alerts.append(
                    dict(
                        event=ident,
                        ts=ts,
                        observed=value * scale,
                        tool=tool,
                        upper=(ref["median_ms"] + threshold * deviation) * scale,
                        feedback=feedback.get(ident),
                    )
                )
    weekdays = defaultdict(list)
    drift = []
    for day, count in sorted(days.items()):
        history = weekdays[day.weekday()]
        expected = median(history) if history else None
        drift.append(
            dict(
                day=day.isoformat(),
                calls=count,
                weekday_median=expected,
                change=count - expected if history else None,
            )
        )
        weekdays[day.weekday()].append(count)
    end = times[-1][0].replace(minute=0, second=0, microsecond=0)
    recent = [activity.get(end - timedelta(hours=i)) for i in reversed(range(48))]
    history = list(prior.get("objective_history", [])) if prior else []
    if not history or history[-1]["target"] != target:
        history.append(dict(target=target, as_of=times[-1][0].isoformat()))
    distribution = stats([x for items in latencies.values() for x in items])
    previous_summary = prior.get("summary", {}) if prior else {}
    summary = dict(distribution, missed=missed)
    remaining = math.floor(len(times) * (100 - pct) / 100 + 1e-10) - missed
    memory = len(
        json.dumps(dict(labels=labels, baseline=baseline, history=history)).encode()
    )
    result = dict(
        drift=drift,
        feedback_ledger=ledger,
        allowance=remaining + missed,
        retained_bytes=retained_size((baseline, labels, history, recent, days)),
        summary=summary,
        profiles=profiles,
        baseline=baseline,
        excluded=total - len(times),
        reset_preview=sorted(baseline),
        hourly=[hourly[i] for i in range(24)],
        weekday_counts=weekdays,
        new_in_session=firsts,
        adjacent=[dict(pair=k, count=v) for k, v in pairs.most_common()],
        dormant_returns=returns,
        median_argument_bytes={k: median(v) for k, v in intervals.items() if v},
        session_lengths=Counter(len(v) for v in sessions.values()),
        alerts=sorted(alerts, key=lambda a: a["ts"]),
        roles={k: sorted(v) for k, v in peers.items()},
        threshold_counts=trials,
        series=labels,
        cardinality=sorted(
            (
                (key, len({row.get(key) for _, row in times}))
                for key in (
                    "server_id",
                    "tool_name",
                    "agent_id",
                    "trace_id",
                    "decision",
                )
            ),
            key=lambda v: -v[1],
        ),
        counter_resets=resets,
        days={d.isoformat(): n for d, n in sorted(days.items())},
        last_48_hours=recent,
        sparkline=chart(recent),
        unit=unit,
        slow=sorted(slow, key=lambda r: -r["latency"]),
        bands={k: distribution[k + "_ms"] * scale for k in ("median", "p95", "p99")},
        objective_history=history,
        remaining=remaining,
        delta={
            k: v - previous_summary[k]
            for k, v in summary.items()
            if k in previous_summary
        },
        metrics=format_prometheus_metrics([r for _, r in times]),
        aggregate_json_bytes=memory,
        dictionary={
            "summary": "milliseconds per call; count and missed are totals",
            "last_48_hours": "calls per hour; null or space means no observation",
            "days": "calls per local calendar day",
            "remaining": "permitted misses minus observed",
            "retained_bytes": "Estimated Python bytes for retained baseline, labels, objectives and activity tiers",
            "aggregate_json_bytes": "encoded size of agent counters, baseline and objective history",
        },
    )
    result["elapsed_ns"] = time.perf_counter_ns() - start
    return result


def retained_size(roots):
    """Count shared objects once. Excludes allocator overhead and temporary samples."""
    import sys

    total = 0
    seen = set()
    pending = list(roots)
    while pending:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        total += sys.getsizeof(item)
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
    return total


def render(result):
    from html import escape

    def table(headings, rows):
        head = "".join("<th>" + escape(h) + "</th>" for h in headings)
        body = "".join(
            "<tr>"
            + "".join(
                "<td>" + escape(str(v) if v is not None else "No reference") + "</td>"
                for v in row
            )
            + "</tr>"
            for row in rows
        )
        return f'<div class="wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'

    values = result["last_48_hours"]
    peak = max((x or 0 for x in values), default=0) or 1
    bars = []
    for i, x in enumerate(values):
        label = f"{47 - i} hours ago, " + (
            "missing sample" if x is None else f"{x} calls"
        )
        mark = (
            '<span class="gap"></span>'
            if x is None
            else f'<span style="height:{max(1, 100 * x / peak):.2f}%"></span>'
        )
        bars.append(f'<li aria-label="{label}" title="{label}">{mark}</li>')
    unit = escape(result["unit"])
    bands = "".join(
        f"<div>{escape(k)}<strong>{v:.4g} {unit}</strong></div>"
        for k, v in result["bands"].items()
    )
    allowance = result["allowance"]
    left = result["remaining"]
    meter = f'<meter aria-label="Remaining allowance" min="0" max="{max(1, allowance)}" value="{max(0, left)}"></meter>'
    history = table(
        ["Date", "Calls", "Prior weekday median", "Change"],
        (
            (r["day"], r["calls"], r["weekday_median"], r["change"])
            for r in result["drift"]
        ),
    )
    peers = table(
        ["Role", "Server and tool", "Median (ms)", "MAD (ms)", "Confidence"],
        (
            (role, key, p["median_ms"], p["mad_ms"], p["confidence"])
            for role, keys in result["roles"].items()
            for key in keys
            for p in [result["profiles"][key]]
        ),
    )
    alerts = table(
        ["Event", "Observed (" + unit + ")", "Upper bound (" + unit + ")", "Review"],
        (
            (
                r["event"],
                r["observed"],
                round(r["upper"], 5),
                r["feedback"] or "Unreviewed",
            )
            for r in result["alerts"]
        ),
    )
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel activity</title><style>
body{{max-width:56rem;margin:auto;padding:1rem;color:#16394a;font:16px/1.5 system-ui;background:#f6f9fb}}
h2{{margin-top:2rem;font-size:1.2rem}}.wrap{{overflow:auto}}table{{width:100%;border-collapse:collapse;background:white}}
td,th{{text-align:left;padding:.65rem;border-bottom:1px solid #cadae0}}th{{background:#e3edf3}}
ol,.bands{{display:flex;gap:2px;padding:0;list-style:none}}ol{{height:8rem;align-items:end}}li{{flex:1;height:100%;display:flex;align-items:end}}
span{{display:block;width:100%;background:#007669}}.gap{{height:100%;background:repeating-linear-gradient(45deg,#ccd8e1 0 3px,#edf2f5 3px 6px)}}
.bands div{{padding:.7rem;flex:1;background:#16394a;color:white}}strong{{display:block;font-size:1.15rem}}meter{{width:100%}}
</style><h1>Sentinel activity</h1><h2>Calls in the last 48 hours</h2><ol>{"".join(bars)}</ol>
<p>Oldest to newest. Stripes indicate missing observations.</p>
<h2>Latency</h2><div class="bands">{bands}</div>
<h2>Error allowance</h2>{meter}<p>{left} of {allowance} permitted misses remaining</p>
<h2>Daily activity</h2>{history}<h2>Peer comparison</h2>{peers}
<h2>Unusual durations</h2>{alerts}
<h2>Collection cost</h2><p>Estimated retained profiles and activity use {result["retained_bytes"]:,} bytes.
Collection took {result["elapsed_ns"] / 1000000:.2f} ms.</p></html>"""
